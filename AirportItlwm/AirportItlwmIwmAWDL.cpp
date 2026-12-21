// SPDX-License-Identifier: GPL-2.0-or-later
#include "AirportItlwmIwmAWDL.hpp"
#if defined(AIRPORT_WCL) && __IO80211_TARGET == __MAC_15_2

#include "AirportItlwmV2.hpp"
#include "AirportItlwmEthernetInterface.hpp"
#include "Airport/macOS15/IO80211ManagementBuffer.h"
#include "ItlIwm.hpp"
#include <AWDLFrameBuilder.hpp>
#include <AWDLFrameParser.hpp>
#include <AWDLDataPayload.hpp>
#include <AWDLElection.hpp>
#include <AWDLPeerProbe.hpp>
#include <ItlIwmHelpers.hpp>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <sys/kpi_mbuf.h>
#include <net/ethernet.h>

extern IOCommandGate *_fCommandGate;

#define super IO80211AWDLProtocol
OSDefineMetaClassAndStructors(AirportItlwmIwmAWDLInterface, IO80211AWDLProtocol)

// ---------------------------------------------------------------------------
// Global bridge state shared with itlwm/hal_iwm/iwm_awdl.cpp
// ---------------------------------------------------------------------------
volatile uint32_t itlAWDLSyncOn = 0;
volatile uint32_t itlAWDLUmiPending = 0;
volatile uint32_t itlAWDLUmiGo = 1;
volatile uint64_t itlAWDLTemplateChangeUS = 0;
volatile int itlAWDLForceMI = 0;
volatile uint32_t itlAWDLSelfMetric = 0;
volatile uint32_t itlAWDLSelfCounter = 0;
volatile uint32_t itlAWDLSelfKnown = 0;
volatile uint32_t itlAWDLSelfElectionId = 0;
volatile uint32_t itlAWDLSelfElectionIdKnown = 0;
volatile int32_t itlAWDLElectionRssiFromMacOS = 0;
ItlAWDL::MacOSElectionChoice itlAWDLMacChoice = {};
volatile uint32_t itlAWDLMacChoiceVersion = 0;

static uint64_t iwmBridgeNowUS()
{
    uint64_t uptime = 0, ns = 0;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns / 1000ULL;
}

static uint16_t iwmBridgeLE16(const uint8_t *p)
{
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}

static uint16_t iwmBridgeBE16(const uint8_t *p)
{
    return (uint16_t(p[0]) << 8) | uint16_t(p[1]);
}

static void iwmBridgePutLE16(uint8_t *p, uint16_t v)
{
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
}

static bool iwmBridgeAppendTLV18(uint8_t *dst, size_t *used, size_t cap,
                                 uint8_t channel, uint8_t channelClass,
                                 uint8_t presence)
{
    if (!dst || !used || !ItlAWDL::fixedScheduleChannel(channel))
        return false;
    const uint8_t opClass = (channelClass == 128U && channel > 14U) ?
        128U : ItlAWDL::globalOperatingClass20(channel);
    if (!opClass)
        return false;
    // Matches ItlIwx SyncEngine.hpp TLV 18 wire layout (44 bytes total, 41-byte payload).
    if (*used > cap || cap - *used < 44U)
        return false;
    const uint8_t pres = (presence >= 1U && presence <= 16U) ? presence : 4U;
    uint8_t *p = dst + *used;
    p[0] = 18;
    iwmBridgePutLE16(p + 1, 41U);
    p[3] = 15;
    p[4] = 3;
    p[5] = 0;
    p[6] = uint8_t(pres - 1U);
    p[7] = 0xff;
    p[8] = 0xff;
    for (unsigned i = 0; i < 16U; ++i) {
        p[9 + 2U * i] = channel;
        p[10 + 2U * i] = opClass;
    }
    p[41] = 0;
    p[42] = 0;
    p[43] = 0;
    *used += 44U;
    return true;
}

static bool iwmBridgeValidUnicast(const uint8_t *addr)
{
    if (!addr || (addr[0] & 1))
        return false;
    uint8_t orAll = 0;
    for (unsigned i = 0; i < 6; ++i)
        orAll |= addr[i];
    return orAll != 0;
}

static mbuf_t iwmBridgeAllocMbuf(size_t len)
{
    mbuf_t m = nullptr;
    unsigned chunks = 1;
    if (mbuf_allocpacket(MBUF_DONTWAIT, len, &chunks, &m) != 0 || !m)
        return nullptr;
    if (mbuf_next(m) || !mbuf_data(m) || mbuf_maxlen(m) < len) {
        mbuf_freem(m);
        return nullptr;
    }
    mbuf_setlen(m, len);
    mbuf_pkthdr_setlen(m, len);
    return m;
}

static bool iwmBridgeCopyMbuf(mbuf_t pkt, uint8_t *dst, size_t wantLen, size_t *nullSegOut = nullptr)
{
    if (!pkt || !dst || wantLen == 0)
        return false;
    size_t copied = 0;
    for (mbuf_t cur = pkt; cur && copied < wantLen; cur = mbuf_next(cur)) {
        const size_t segLen = mbuf_len(cur);
        if (segLen == 0)
            continue;
        const void *segData = mbuf_data(cur);
        if (!segData) {
            if (nullSegOut)
                *nullSegOut = segLen;
            return false;
        }
        const size_t rem = wantLen - copied;
        const size_t take = segLen < rem ? segLen : rem;
        memcpy(dst + copied, segData, take);
        copied += take;
    }
    return copied == wantLen;
}

static void iwmBridgeEncodeScheduleTLV4(uint8_t sync[73], uint8_t channel, uint8_t classCode,
                                        uint16_t awPeriod, uint16_t afPeriod,
                                        uint8_t presence, const uint8_t masterAddr[6],
                                        uint16_t remainingAW, uint16_t awCounter)
{
    memset(sync, 0, 73);
    const uint16_t period = awPeriod ? awPeriod : 16U;
    const uint16_t actionPeriod = afPeriod ? afPeriod : 110U;
    const uint8_t pres = (presence >= 1U && presence <= 16U) ? presence : 4U;
    const uint16_t eawTU = uint16_t(pres * period);
    const uint16_t nextWindowTU = (remainingAW && remainingAW <= eawTU) ? remainingAW : period;
    const uint32_t elapsedTU = uint32_t(eawTU) - nextWindowTU;
    const uint8_t opClass = (classCode == 128U && channel > 14U) ?
        128U : ItlAWDL::globalOperatingClass20(channel);
    // Matches ItlIwx SyncEngine.hpp:652-670 full 73-byte TLV 4 wire layout.
    sync[0] = channel;                          // next channel
    iwmBridgePutLE16(sync + 1, nextWindowTU);   // tx down counter (TU to next EAW)
    sync[3] = channel;                          // master channel
    sync[4] = 0x00;                             // reserved (SyncEngine leaves 0)
    iwmBridgePutLE16(sync + 5, period);         // AW period (TU)
    iwmBridgePutLE16(sync + 7, actionPeriod);   // AF period (TU)
    iwmBridgePutLE16(sync + 9, 0x1800U);        // flags (SyncEngine value)
    iwmBridgePutLE16(sync + 11, period);        // guard / window length (TU)
    iwmBridgePutLE16(sync + 13, period);        // window length (TU)
    iwmBridgePutLE16(sync + 15, elapsedTU < period ? uint16_t(period - elapsedTU) : 0U);
    for (unsigned i = 17; i < 21; ++i)
        sync[i] = uint8_t(pres - 1U);
    if (masterAddr)
        memcpy(sync + 21, masterAddr, 6);
    sync[27] = pres;
    iwmBridgePutLE16(sync + 29, awCounter);
    iwmBridgePutLE16(sync + 31, awCounter);
    // Embedded 38-byte channel sequence (bytes 33..70; bytes 71..72 stay 0).
    sync[33] = 15;
    sync[34] = 3;
    sync[35] = 0;
    sync[36] = uint8_t(pres - 1U);
    sync[37] = 0xff;
    sync[38] = 0xff;
    if (opClass) {
        for (unsigned i = 0; i < 16U; ++i) {
            sync[39 + 2U * i] = channel;
            sync[40 + 2U * i] = opClass;
        }
    }
}

bool itlAWDLBuildAllowed()
{
    int optIn = 0, iwmOff = 0, globalOff = 0;
    PE_parse_boot_argn("-iwmawdltest", &optIn, sizeof(optIn));
    PE_parse_boot_argn("-iwmawdloff", &iwmOff, sizeof(iwmOff));
    PE_parse_boot_argn("-itlawdloff", &globalOff, sizeof(globalOff));
    return optIn != 0 && iwmOff == 0 && globalOff == 0;
}

static unsigned gIwmAwdlFixedChannel = 149U;
static unsigned gIwmAwdlChannelClass = 0U;

void itlAWDLSetFixedChannel(unsigned ch)
{
    gIwmAwdlFixedChannel = ch;
}

void itlAWDLSetChannelClass(unsigned cls)
{
    gIwmAwdlChannelClass = cls;
}

void itlAWDLSetExternalClock(const ItlAWDL::ElectionAdvert *, const ItlAWDL::Clock *, uint64_t)
{
    // Clock following is handled locally inside iwm_awdl.cpp; macOS peer manager runs its own sync.
}

int itlAWDLNoteCardStreams(const struct ieee80211com *ic)
{
    if (!ic)
        return 1;
    // OpenBSD net80211 advertises 2-stream HT MCS rates in ic_sup_mcs[1].
    return (ic->ic_sup_mcs[1] != 0) ? 2 : 1;
}

static AirportItlwmIwmAWDLInterface *iwmAWDLFromOwner(IOEthernetController *owner)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->iwmAWDLInterface : nullptr;
}

// Borrowed mbuf: caller (iwm_awdl_rx_observe) retains ownership and frees packet.
IOReturn itlAWDLReceiveAction(IOEthernetController *owner, mbuf_t packet, size_t frameLength,
                              uint32_t channel, int32_t rssi)
{
    auto *iface = iwmAWDLFromOwner(owner);
    if (!iface)
        return kIOReturnNotReady;
    return iface->receiveActionFrame(packet, frameLength, channel, rssi);
}

void itlAWDLObserveData(IOEthernetController *owner, const uint8_t *frame, size_t length)
{
    if (auto *iface = iwmAWDLFromOwner(owner))
        iface->observeDataFrame(frame, length);
}

IOReturn itlAWDLBuildSyncProbe(IOEthernetController *owner, mbuf_t *packet, uint64_t nowUS)
{
    auto *iface = iwmAWDLFromOwner(owner);
    return iface ? iface->buildSyncProbe(packet, nowUS) : kIOReturnNotReady;
}

IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet)
{
    auto *iface = iwmAWDLFromOwner(owner);
    return iface ? iface->buildTransmit(packet) : kIOReturnNotReady;
}

unsigned itlAWDLTransmitQueued(IOEthernetController *owner)
{
    auto *iface = iwmAWDLFromOwner(owner);
    return iface ? iface->transmitQueuedCount() : 0U;
}

bool itlAWDLServiceTransmit(IOEthernetController *owner)
{
    auto *iface = iwmAWDLFromOwner(owner);
    return iface ? iface->serviceTransmit() : false;
}

void itlAWDLNoteExternalData(const uint8_t *peerMac, bool isRx, uint64_t nowUS)
{
    (void)peerMac;
    (void)isRx;
    (void)nowUS;
}

void itlAWDLResetExternalData()
{
    // Nothing cached outside AirportItlwmIwmAWDLInterface.
}

void itlAWDLNotifyWindow(IOEthernetController *owner, bool start, uint32_t channel,
                         bool width80, uint64_t nowUS)
{
    if (auto *iface = iwmAWDLFromOwner(owner))
        iface->notifyWindow(start, channel, width80, nowUS);
}

// ---------------------------------------------------------------------------
// AirportItlwmIwmAWDLInterface implementation
// ---------------------------------------------------------------------------
bool AirportItlwmIwmAWDLInterface::init(IO80211Controller *controller, ether_addr *mac,
                                        unsigned role, const char *prefix)
{
    if (!mac || role != APPLE80211_VIF_AWDL || !iwmBridgeValidUnicast(mac->octet))
        return false;
    auto *owner = OSDynamicCast(AirportItlwm, controller);
    radio = owner ? OSDynamicCast(ItlIwm, owner->fHalService) : nullptr;
    if (!radio || !itlAWDLBuildAllowed())
        return false;
    radio->retain();
    address = *mac;
    bsd = nullptr;
    llwInterface = nullptr;
    llwBSD = nullptr;
    timer = nullptr;
    interfaceEnabled = false;
    linkUp = false;
    nativeSyncReady = false;
    stopping = false;
    llwActive = false;
    llwLinkUp = false;
    llwParamsConfigured = false;
    llwParamsEnabled = false;
    nativeSequenceValid = false;
    reportedLinkQuality = -2;
    llwCreateRequests = 0;
    llwDestroyRequests = 0;
    llwParamsGetCalls = 0;
    llwParamsSetCalls = 0;
    setEnableCalls = 0;
    setEnableLast = kIOReturnSuccess;
    ioctlSeen = 0;
    ioctlUnsupported = 0;
    ioctlFailed = 0;
    ioctlCalls = 0;
    syncEnabled = false;
    fixedChannel = gIwmAwdlFixedChannel ? gIwmAwdlFixedChannel : 149U;
    channelClass = gIwmAwdlChannelClass;
    syncParams = {};
    syncParams.version = APPLE80211_VERSION;
    syncParams.availability_window_length = 16;
    syncParams.availability_window_period = 16;
    syncParams.extension_length = 16;
    syncParams.synchronization_frame_period = 110;
    syncState = {};
    syncState.version = APPLE80211_VERSION;
    memcpy(syncState.sync_master_addr, address.octet, 6);
    extParams = {};
    extParams.version = APPLE80211_VERSION;
    electionId = {};
    electionId.version = APPLE80211_VERSION;
    electionMetric = {};
    electionMetric.version = APPLE80211_VERSION;
    electionMetric.metric = 100;
    channelSequence = {};
    channelSequence.version = APPLE80211_VERSION;
    channelSequence.length = 16;
    channelSequence.encoding = 1;
    channelSequence.step_count = 3;
    channelSequence.fill_channel = 0xff;
    for (unsigned i = 0; i < 16; ++i) {
        channelSequence.seqs[i].version = APPLE80211_VERSION;
        channelSequence.seqs[i].channel = fixedChannel;
        channelSequence.seqs[i].flags = fixedChannel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
        if (channelClass == 128)
            channelSequence.seqs[i].flags |= APPLE80211_C_FLAG_80MHZ;
    }
    nativeSequence = {};
    masterChannel = {};
    masterChannel.version = APPLE80211_VERSION;
    masterChannel.master_channel = uint16_t(fixedChannel);
    secondaryMasterChannel = {};
    secondaryMasterChannel.version = APPLE80211_VERSION;
    rssiThresholds = {};
    rssiThresholds.version = APPLE80211_VERSION;
    rssiThresholds.sync_edge = -70;
    presenceMode = {};
    presenceMode.version = APPLE80211_VERSION;
    presenceMode.mode = 4;
    electionParams = {};
    electionParams.version = APPLE80211_VERSION;
    electionParams.format = 1;
    memcpy(electionParams.master, address.octet, 6);
    electionParams.master_metric = 100;
    electionParams.self_metric = 100;
    afTxMode = {};
    afTxMode.version = APPLE80211_VERSION;
    llwParams = {};
    llwParams.version = APPLE80211_VERSION;
    minRateMbps = 12;
    memset(staticTemplate, 0, sizeof(staticTemplate));
    staticTemplateLen = 0;
    memset(miTemplate, 0, sizeof(miTemplate));
    miTemplateLen = 0;
    memset(umiTemplate, 0, sizeof(umiTemplate));
    umiTemplateLen = 0;
    memset(umiPeer, 0, sizeof(umiPeer));
    umiReady = false;
    umiStoredUS = 0;
    probeSequence = 0;
    dataSequence = 0;
    awdlDataSeq = 0;
    syncMIBuilt = syncPSFBuilt = syncFallbackBuilt = 0;
    actionDelivered = actionDropped = 0;
    rxDataDelivered = rxDataDropped = 0;
    txQueuedCount = txBuiltCount = txDroppedCount = 0;
    lastPeerNotifyUS = 0;
    nativeWindowOpen = false;
    nativeWindowCounter = 0;
    nativeWindowChannel = 0;
    nativeWindowStarts = nativeWindowEnds = nativeWindowErrors = 0;
    peerReachabilityChanges = 0;
    nativeDataPeerNotifications = 0;
    nativeDataPeerMisses = 0;
    nativeDataPeerLockMisses = 0;
    seqSetCalls = 0;
    seqGetCalls = 0;
    serviceMerge = {};
    memset(txRing, 0, sizeof(txRing));
    txHead = txTail = txUsed = 0;

    if (!super::init(controller, mac, role, prefix)) {
        OSSafeReleaseNULL(radio);
        return false;
    }
    XYLog("[iwm-awdl] initialized awdl0 interface mac=%s\n", ether_sprintf(address.octet));
    return true;
}

bool AirportItlwmIwmAWDLInterface::start(IOService *provider)
{
    if (!super::start(provider))
        return false;
    IOTimerEventSource::Action tickAction = [](OSObject *owner, IOTimerEventSource *) {
        static_cast<AirportItlwmIwmAWDLInterface *>(owner)->tick();
    };
    timer = IOTimerEventSource::timerEventSource(this, tickAction);
    if (!timer || radio->getMainWorkLoop()->addEventSource(timer) != kIOReturnSuccess) {
        OSSafeReleaseNULL(timer);
        super::stop(provider);
        return false;
    }
    timer->setTimeoutMS(250);
    XYLog("[iwm-awdl] started awdl0 interface\n");
    return true;
}

void AirportItlwmIwmAWDLInterface::drainTxQueue()
{
    txHead = 0;
    txTail = 0;
    txUsed = 0;
}

void AirportItlwmIwmAWDLInterface::stop(IOService *provider)
{
    stopping = true;
    itlAWDLSyncOn = 0;
    itlAWDLUmiPending = 0;
    llwActive = false;
    llwLinkUp = false;
    llwParamsEnabled = false;
    if (llwInterface)
        llwInterface->setInterfaceEnable(false);
    if (llwBSD) {
        llwBSD->stopOutputThread();
        if (llwBSD->getIfnet())
            llwBSD->setLinkState(kIO80211NetworkLinkDown);
    }
    if (timer) {
        timer->cancelTimeout();
        if (radio && radio->getMainWorkLoop())
            radio->getMainWorkLoop()->removeEventSource(timer);
        OSSafeReleaseNULL(timer);
    }
    drainTxQueue();
    postNativeWindowEnd(iwmBridgeNowUS());
    updateLinkState(false);
    super::stop(provider);
    XYLog("[iwm-awdl] stopped awdl0 interface (rxAct=%u rxData=%u txBuilt=%u)\n",
          actionDelivered, rxDataDelivered, txBuiltCount);
}

void AirportItlwmIwmAWDLInterface::free()
{
    drainTxQueue();
    OSSafeReleaseNULL(radio);
    super::free();
}

IOReturn AirportItlwmIwmAWDLInterface::setMacAddress(ether_addr &mac)
{
    if (!iwmBridgeValidUnicast(mac.octet))
        return kIOReturnBadArgument;
    address = mac;
    if (radio) {
        memcpy(radio->com.sc_awdl.awdl_addr, mac.octet, 6);
        radio->com.sc_awdl.addr_known = true;
    }
    XYLog("[iwm-awdl] setMacAddress %s\n", ether_sprintf(mac.octet));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getHardwareAddress(ether_addr *out)
{
    if (!out)
        return kIOReturnBadArgument;
    *out = address;
    return kIOReturnSuccess;
}

void AirportItlwmIwmAWDLInterface::updateLinkState(bool up)
{
    if (up == linkUp)
        return;
    linkUp = up;
    if (up) {
        if (reportedLinkQuality != 100) {
            reportLinkQuality(100);
            reportedLinkQuality = 100;
        }
        IO80211VirtualInterface::setLinkState(kIO80211NetworkLinkUp, 0);
        if (bsd)
            bsd->setLinkState(kIO80211NetworkLinkUp);
    } else {
        if (reportedLinkQuality != -2) {
            reportLinkQuality(uint32_t(-2));
            reportedLinkQuality = -2;
        }
        IO80211VirtualInterface::setLinkState(kIO80211NetworkLinkDown, 0);
        if (bsd)
            bsd->setLinkState(kIO80211NetworkLinkDown);
    }
    syncNativeReady(up && syncEnabled);
}

void AirportItlwmIwmAWDLInterface::syncNativeReady(bool ready)
{
    if (ready == nativeSyncReady)
        return;
    auto *manager = AirportAWDLGetNativePeerManager(this);
    if (!manager || !manager->metaCast("IO80211AWDLPeerManager"))
        return;
    nativeSyncReady = ready;
    AirportAWDLNativeSyncStateChanged(manager);
}

void AirportItlwmIwmAWDLInterface::publishDiag(bool force)
{
    if (!force && !interfaceEnabled)
        return;
    setProperty("IwmAWDLIoctlSeen", ioctlSeen, 64);
    setProperty("IwmAWDLIoctlUnsupported", ioctlUnsupported, 64);
    setProperty("IwmAWDLIoctlFailed", ioctlFailed, 64);
    setProperty("IwmAWDLIoctlCalls", ioctlCalls, 32);
    setProperty("IwmAWDLIfEnable", interfaceEnabled ? 1U : 0U, 8);
    setProperty("IwmAWDLSyncOn", syncEnabled ? 1U : 0U, 8);
    setProperty("IwmAWDLLinkUp", linkUp ? 1U : 0U, 8);
    setProperty("IwmAWDLLLWActive", llwActive ? 1U : 0U, 8);
    setProperty("IwmAWDLLLWCreate", llwCreateRequests, 32);
    setProperty("IwmAWDLLLWDestroy", llwDestroyRequests, 32);
    setProperty("IwmAWDLLLWGet", llwParamsGetCalls, 32);
    setProperty("IwmAWDLLLWSet", llwParamsSetCalls, 32);
    setProperty("IwmAWDLSetEnableCalls", setEnableCalls, 32);
    setProperty("IwmAWDLSetEnableLast", uint32_t(setEnableLast), 32);
    setProperty("IwmAWDLChannel", fixedChannel, 32);
    setProperty("IwmAWDLActionRx", actionDelivered, 32);
    setProperty("IwmAWDLDataRx", rxDataDelivered, 32);
    setProperty("IwmAWDLDataDrop", rxDataDropped, 32);
    setProperty("IwmAWDLTxBuilt", txBuiltCount, 32);
    setProperty("IwmAWDLTxDrop", txDroppedCount, 32);
    setProperty("IwmAWDLSyncMI", syncMIBuilt, 32);
    setProperty("IwmAWDLSyncPSF", syncPSFBuilt, 32);
    setProperty("IwmAWDLWinStarts", nativeWindowStarts, 32);
    setProperty("IwmAWDLWinEnds", nativeWindowEnds, 32);
    setProperty("IwmAWDLWinErrors", nativeWindowErrors, 32);
    setProperty("IwmAWDLPeerReach", peerReachabilityChanges, 32);
    setProperty("IwmAWDLPeerNotify", nativeDataPeerNotifications, 32);
    setProperty("IwmAWDLPeerMiss", nativeDataPeerMisses, 32);
    setProperty("IwmAWDLLockMiss", nativeDataPeerLockMisses, 32);
    setProperty("IwmAWDLSeqSet", seqSetCalls, 32);
    setProperty("IwmAWDLSeqGet", seqGetCalls, 32);
}

SInt32 AirportItlwmIwmAWDLInterface::setInterfaceEnable(bool enable)
{
    if (!radio || stopping)
        return kIOReturnNotReady;
    if (radio->getMainWorkLoop() && !radio->getMainWorkLoop()->inGate()) {
        return radio->getMainCommandGate()->runAction(
            [](OSObject *, void *self, void *on, void *, void *) -> IOReturn {
                return static_cast<AirportItlwmIwmAWDLInterface *>(self)->setInterfaceEnable(on != nullptr);
            }, this, enable ? this : nullptr);
    }
    ++setEnableCalls;
    const SInt32 result = IO80211VirtualInterface::setInterfaceEnable(enable);
    setEnableLast = result;
    if (result) {
        XYLog("[iwm-awdl] setInterfaceEnable(%d) failed: 0x%x\n", enable ? 1 : 0, unsigned(result));
        publishDiag(true);
        return result;
    }
    interfaceEnabled = enable;
    if (!enable) {
        syncEnabled = false;
        itlAWDLSyncOn = 0;
        postNativeWindowEnd(iwmBridgeNowUS());
        updateLinkState(false);
        drainTxQueue();
    } else if (radio->com.sc_awdl.enabled) {
        memcpy(radio->com.sc_awdl.awdl_addr, address.octet, 6);
        radio->com.sc_awdl.addr_known = true;
        updateLinkState(true);
        if (timer)
            timer->setTimeoutMS(1);
    }
    XYLog("[iwm-awdl] setInterfaceEnable(%d) sync=%d radio=%d\n",
          enable ? 1 : 0, syncEnabled ? 1 : 0, radio->com.sc_awdl.enabled ? 1 : 0);
    publishDiag(true);
    return kIOReturnSuccess;
}

void AirportItlwmIwmAWDLInterface::syncLLWLinkState()
{
    if (!llwActive)
        return;
    if (llwInterface && llwInterface->isSkywalkNative()) {
        if (!llwInterface->getBSDInterface())
            return;
        if (!llwInterface->isEnabled())
            llwInterface->setInterfaceEnable(true);
        llwLinkUp = llwInterface->isEnabled();
        return;
    }
    if (llwBSD && llwBSD->getIfnet()) {
        if (llwInterface && !llwInterface->isEnabled())
            llwInterface->setInterfaceEnable(true);
        llwBSD->startOutputThread();
        if (!llwLinkUp) {
            llwBSD->setLinkState(kIO80211NetworkLinkUp);
            llwLinkUp = true;
        }
    }
}

IOReturn AirportItlwmIwmAWDLInterface::enqueueLLWFrame(mbuf_t packet)
{
    if (!packet)
        return kIOReturnBadArgument;
    if (radio && radio->getMainWorkLoop() && !radio->getMainWorkLoop()->inGate()) {
        return radio->getMainCommandGate()->runAction(
            [](OSObject *, void *arg, void *pkt, void *, void *) -> IOReturn {
                return static_cast<AirportItlwmIwmAWDLInterface *>(arg)->enqueueLLWFrame(
                    static_cast<mbuf_t>(pkt));
            }, this, packet);
    }
    if (stopping || !interfaceEnabled || txUsed >= kTxRingCapacity) {
        mbuf_freem(packet);
        ++txDroppedCount;
        return stopping || !interfaceEnabled ? kIOReturnNotReady : kIOReturnNoResources;
    }
    const size_t total = mbuf_pkthdr_len(packet);
    if (total < 14 || total > kMaxEthFrameLen) {
        mbuf_freem(packet);
        ++txDroppedCount;
        return kIOReturnBadArgument;
    }
    size_t nullSeg = 0;
    const bool ok = iwmBridgeCopyMbuf(packet, txRing[txTail].bytes, total, &nullSeg);
    mbuf_freem(packet);
    if (!ok) {
        ++txDroppedCount;
        if (txDroppedCount <= 8)
            XYLog("[iwm-awdl] dropped malformed llw tx mbuf total=%zu nullSeg=%zu\n", total, nullSeg);
        return kIOReturnError;
    }
    txRing[txTail].length = uint16_t(total);
    txTail = (txTail + 1) % kTxRingCapacity;
    ++txUsed;
    ++txQueuedCount;
    if (timer)
        timer->setTimeoutMS(1);
    return kIOReturnSuccess;
}

bool AirportItlwmIwmAWDLInterface::continuityMediaActive() const
{
    if (!interfaceEnabled || !syncEnabled || stopping || !radio || !radio->com.sc_awdl.enabled)
        return false;
    if (llwActive && llwParamsEnabled)
        return true;
    const uint64_t now = iwmBridgeNowUS();
    const uint64_t lastData = radio->com.sc_awdl.last_data_us;
    if (lastData && now >= lastData && (now - lastData) < 2000000ULL)
        return true;
    const uint64_t lastBulk = radio->com.sc_awdl.last_bulk_us;
    if (lastBulk && now >= lastBulk && (now - lastBulk) < 2000000ULL)
        return true;
    return false;
}

void AirportItlwmIwmAWDLInterface::notifyInfrastructureReady()
{
    if (stopping || !interfaceEnabled || !syncEnabled)
        return;
    if (timer)
        timer->setTimeoutMS(1);
}

void AirportItlwmIwmAWDLInterface::noteAWDLDriverReset()
{
    // Re-evaluation happens on ItlIwm::iwm_awdl_on_hw_up().
}

void AirportItlwmIwmAWDLInterface::noteCountryCode(const char *cc)
{
    if (!cc || !cc[0] || !radio)
        return;
    const bool band5G = radio->com.sc_nvm.sku_cap_band_52GHz_enable != 0;
    const uint8_t preferred = ItlIwmAC8260::selectAwdlChannel(radio->com.sc_awdl.req_channel, band5G);
    if (preferred && preferred != fixedChannel) {
        fixedChannel = preferred;
        gIwmAwdlFixedChannel = preferred;
        masterChannel.master_channel = preferred;
        for (unsigned i = 0; i < 16U; ++i) {
            channelSequence.seqs[i].channel = preferred;
            channelSequence.seqs[i].flags = preferred <= 14U ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
            if (channelClass == 128U && preferred > 14U)
                channelSequence.seqs[i].flags |= APPLE80211_C_FLAG_80MHZ;
        }
        XYLog("[iwm-awdl] country=%c%c -> preferred AWDL channel %u\n",
              cc[0], cc[1] ? cc[1] : ' ', preferred);
    }
}

void AirportItlwmIwmAWDLInterface::tick()
{
    if (stopping)
        return;
    if (interfaceEnabled && syncEnabled && bsd && bsd->getIfnet()) {
        serviceTransmit();
        syncLLWLinkState();
        if (!linkUp)
            updateLinkState(true);
        else
            syncNativeReady(true);
    } else if (llwActive) {
        syncLLWLinkState();
    }
    if ((radio->com.sc_awdl.tick_count % 40U) == 0U && interfaceEnabled)
        publishDiag(false);
    if (timer)
        timer->setTimeoutMS(interfaceEnabled && syncEnabled ? 100 : 500);
}

void AirportItlwmIwmAWDLInterface::setFixedChannel(unsigned ch)
{
    fixedChannel = ch;
    gIwmAwdlFixedChannel = ch;
}

void AirportItlwmIwmAWDLInterface::setChannelClass(unsigned cls)
{
    channelClass = cls;
    gIwmAwdlChannelClass = cls;
}

void AirportItlwmIwmAWDLInterface::postNativeWindowEnd(uint64_t nowUS)
{
    if (!nativeWindowOpen)
        return;
    auto *controller = getController();
    if (!controller) {
        nativeWindowOpen = false;
        return;
    }
    apple80211_availability_window_extensions_end end = {};
    end.timestamp_be = OSSwapHostToBigInt32(uint32_t(nowUS));
    if (controller->postMessage(this, APPLE80211_M_AWDL_AVAILABILITY_WINDOW_EXTENSIONS_END,
                                &end, sizeof(end), true) != kIOReturnSuccess) {
        ++nativeWindowErrors;
        return;
    }
    nativeWindowOpen = false;
    ++nativeWindowEnds;
}

void AirportItlwmIwmAWDLInterface::postNativeWindowStart(uint32_t ch, bool width80, uint64_t nowUS)
{
    if (stopping || !interfaceEnabled || !syncEnabled)
        return;
    auto *controller = getController();
    if (!controller)
        return;
    const uint32_t activeCh = ch ? ch : (fixedChannel ? fixedChannel : 149U);
    if (nativeWindowOpen) {
        postNativeWindowEnd(nowUS);
        if (nativeWindowOpen)
            return; // Keep END strictly ordered before START.
    }
    apple80211_availability_window_start start = {};
    start.aw_counter = ++nativeWindowCounter;
    start.sync_state = 1; // Advertising-master profile supported by SYNC_STATE.
    memcpy(start.sync_master,
           iwmBridgeValidUnicast(syncState.sync_master_addr) ? syncState.sync_master_addr : address.octet, 6);
    memcpy(start.top_master,
           iwmBridgeValidUnicast(electionParams.master) ? electionParams.master : address.octet, 6);
    start.timestamp_be = OSSwapHostToBigInt32(uint32_t(nowUS));
    start.channel.version = APPLE80211_VERSION;
    start.channel.channel = activeCh;
    start.channel.flags = ((width80 && activeCh > 14U) ? APPLE80211_C_FLAG_80MHZ : APPLE80211_C_FLAG_20MHZ) |
        (activeCh <= 14U ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ);
    if (controller->postMessage(this, APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START,
                                &start, sizeof(start), true) != kIOReturnSuccess) {
        ++nativeWindowErrors;
        return;
    }
    nativeWindowOpen = true;
    nativeWindowChannel = activeCh;
    ++nativeWindowStarts;
}

void AirportItlwmIwmAWDLInterface::notifyWindow(bool start, uint32_t channel, bool width80, uint64_t nowUS)
{
    if (start)
        postNativeWindowStart(channel, width80, nowUS);
    else
        postNativeWindowEnd(nowUS);
}

void AirportItlwmIwmAWDLInterface::notifyNativeDataPeer(const uint8_t *peerMac, bool transmit,
                                                        size_t ethBytes, uint64_t nowUS)
{
    if (!peerMac || !iwmBridgeValidUnicast(peerMac) || memcmp(peerMac, address.octet, 6) == 0)
        return;
    auto *manager = AirportAWDLGetNativePeerManager(this);
    if (!manager || !manager->metaCast("IO80211AWDLPeerManager"))
        return;
    AirportAWDLNativeDataCountersDelta delta = {};
    AbsoluteTime now;
    clock_get_uptime(&now);
    if (transmit) {
        delta.txPackets = 1;
        delta.txBytes = ethBytes;
        AirportAWDLSetNativeTxActivity(manager, now);
    } else {
        delta.rxPackets = 1;
        delta.rxBytes = ethBytes;
        AirportAWDLSetNativeRxActivity(manager, now);
    }
    AirportAWDLUpdateNativeDataCounters(manager, &delta);
    // Match ItlIwx: only RX unicast frames notify peerDiscoveredOnBothSide(), so unconfirmed
    // TX never consumes the 50 ms throttle window or marks an unresponsive peer reachable.
    if (transmit)
        return;
    if (nowUS < lastPeerNotifyUS || nowUS - lastPeerNotifyUS >= 50000ULL) {
        if (AirportAWDLLockNativePeers(manager)) {
            uint8_t key[6];
            memcpy(key, peerMac, 6);
            bool notified = false;
            if (OSObject *peer = AirportAWDLFindNativePeer(manager, key)) {
                if (peer->metaCast("IO80211AWDLPeer")) {
                    const int previous = AirportAWDLNativePeerReachability(peer);
                    AirportAWDLNativePeerReceivedData(peer);
                    const int current = AirportAWDLNativePeerReachability(peer);
                    if (current != previous) {
                        AirportAWDLDecrementNativeReachability(manager, previous);
                        AirportAWDLIncrementNativeReachability(manager, current);
                        ++peerReachabilityChanges;
                    }
                    ++nativeDataPeerNotifications;
                    notified = true;
                } else {
                    ++nativeDataPeerMisses;
                }
            } else {
                ++nativeDataPeerMisses;
            }
            AirportAWDLUnlockNativePeers(manager);
            // Only consume the 50 ms throttle window when a real AWDL peer entry was updated.
            if (notified)
                lastPeerNotifyUS = nowUS;
        } else {
            ++nativeDataPeerLockMisses;
        }
    }
}

// Caller retains ownership of packet and must free it after this call returns.
IOReturn AirportItlwmIwmAWDLInterface::receiveActionFrame(mbuf_t packet, size_t frameLength,
                                                          uint32_t channel, int32_t rssi)
{
    if (!packet)
        return kIOReturnBadArgument;
    if (stopping || !bsd || !bsd->getIfnet() || frameLength < 40) {
        ++actionDropped;
        return kIOReturnNotReady;
    }
    if (mbuf_next(packet) || mbuf_len(packet) < frameLength) {
        ++actionDropped;
        return kIOReturnBadArgument;
    }
    const auto *frame = static_cast<const uint8_t *>(mbuf_data(packet));
    if (!frame) {
        ++actionDropped;
        return kIOReturnBadArgument;
    }
    const uint64_t receivedUS = iwmBridgeNowUS();
    AirportAWDL::NativeActionMetadata metadata;
    const uint32_t band = channel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
    if (!metadata.fill(frame, frameLength, uint16_t(channel), int16_t(rssi), band, receivedUS)) {
        ++actionDropped;
        return kIOReturnBadArgument;
    }
    auto *pool = getMgmtFramePool();
    auto *buffer = pool ? pool->getBuffer() : nullptr;
    if (!buffer) {
        ++actionDropped;
        return kIOReturnNoMemory;
    }
    void *bytes = buffer->getBytesNoCopy();
    const size_t hdrLen = (frame[1] & 0x80) ? 28 : 24;
    if (!bytes || frameLength <= hdrLen || frameLength - hdrLen > buffer->getCapacity()) {
        buffer->returnBuffer();
        ++actionDropped;
        return kIOReturnNoSpace;
    }
    const size_t bodyLen = frameLength - hdrLen;
    const size_t merged = serviceMerge.process(
        frame + 10, frame + hdrLen, bodyLen,
        static_cast<uint8_t *>(bytes), buffer->getCapacity(), receivedUS);
    if (merged) {
        buffer->setLength(merged);
    } else {
        memcpy(bytes, frame + hdrLen, bodyLen);
        buffer->setLength(bodyLen);
    }
    ++actionDelivered;
    retain();
    bpfTapInput(buffer, 12, &metadata, sizeof(metadata));
    release();
    return kIOReturnSuccess;
}

void AirportItlwmIwmAWDLInterface::observeDataFrame(const uint8_t *frame, size_t length)
{
    // Caller (iwm_awdl_rx_observe) appends 4 trailing FCS bytes (includesFCS=true), matching ItlIwx.
    if (stopping || !bsd || !bsd->getIfnet() || !frame || length < 24 + 4 + 8) {
        ++rxDataDropped;
        return;
    }
    const size_t payloadLimit = length - 4;
    const uint8_t fc0 = frame[0];
    const uint8_t fc1 = frame[1];
    if ((fc0 & 0x0c) != 0x08 || (fc1 & 0x03) != 0x00)
        return;
    size_t hdrLen = 24;
    if (fc0 & 0x80)
        hdrLen += 2;
    if (fc1 & 0x80)
        hdrLen += 4;
    if (payloadLimit <= hdrLen + 16) {
        ++rxDataDropped;
        return;
    }
    // Primary path: AirportAWDL::parseDataMPDU handles plain AWDL IPv6, length-prefixed RFC 1042
    // SNAP wrappers (sent by iPad/iPhone for Bonjour mDNS/AirDrop), A-MSDU, and trailing pad bytes.
    AirportAWDL::DataBatch batch = {};
    if (AirportAWDL::parseDataMPDU(frame, payloadLimit, batch, false) == AirportAWDL::ParseResult::Valid &&
        batch.count > 0) {
        for (unsigned i = 0; i < batch.count; ++i) {
            const AirportAWDL::DataView &dv = batch.frames[i];
            if (!dv.payload || dv.size == 0 || dv.size > 1500) {
                ++rxDataDropped;
                continue;
            }
            const size_t ethLen = 14 + dv.size;
            mbuf_t pkt = iwmBridgeAllocMbuf(ethLen);
            if (!pkt) {
                ++rxDataDropped;
                continue;
            }
            auto *out = static_cast<uint8_t *>(mbuf_data(pkt));
            memcpy(out, dv.destination, 6);
            memcpy(out + 6, dv.source, 6);
            out[12] = 0x86;
            out[13] = 0xdd;
            memcpy(out + 14, dv.payload, dv.size);
            // IOEthernetInterface::inputPacket() always takes ownership of pkt, even when returning 0.
            if (bsd->inputPacket(pkt, uint32_t(ethLen))) {
                ++rxDataDelivered;
                if (iwmBridgeValidUnicast(dv.destination) &&
                    memcmp(dv.destination, address.octet, 6) == 0 &&
                    iwmBridgeValidUnicast(dv.source))
                    notifyNativeDataPeer(dv.source, false, ethLen, iwmBridgeNowUS());
            } else {
                ++rxDataDropped;
            }
        }
        return;
    }

    const uint8_t *dst = frame + 4;
    const uint8_t *src = frame + 10;
    const uint8_t *body = frame + hdrLen;
    const size_t bodyLen = payloadLimit - hdrLen;

    uint16_t etherType = 0;
    const uint8_t *l3Payload = nullptr;
    size_t l3Len = 0;

    ItlAWDL::IPv6PayloadView view = {};
    if (ItlAWDL::parseIPv6DataPayload(body, bodyLen, &view) == ItlAWDL::ParseResult::Valid) {
        etherType = 0x86dd;
        l3Payload = view.bytes;
        l3Len = view.length;
    } else if (bodyLen >= 16 && body[0] == 0xaa && body[1] == 0xaa && body[2] == 0x03 &&
               body[4] == 0x17 && body[5] == 0xf2 && body[6] == 0x08 && body[7] == 0x00) {
        etherType = iwmBridgeBE16(body + 14);
        l3Payload = body + 16;
        l3Len = bodyLen - 16;
    } else if (bodyLen >= 8 && body[0] == 0xaa && body[1] == 0xaa && body[2] == 0x03 &&
               body[3] == 0x00 && body[4] == 0x00 && body[5] == 0x00 &&
               iwmBridgeBE16(body + 6) >= 0x0600) {
        etherType = iwmBridgeBE16(body + 6);
        l3Payload = body + 8;
        l3Len = bodyLen - 8;
    } else {
        ++rxDataDropped;
        return;
    }

    if (!l3Payload || l3Len == 0 || l3Len > 1500) {
        ++rxDataDropped;
        return;
    }
    const size_t ethLen = 14 + l3Len;
    mbuf_t pkt = iwmBridgeAllocMbuf(ethLen);
    if (!pkt) {
        ++rxDataDropped;
        return;
    }
    auto *out = static_cast<uint8_t *>(mbuf_data(pkt));
    memcpy(out, dst, 6);
    memcpy(out + 6, src, 6);
    out[12] = uint8_t(etherType >> 8);
    out[13] = uint8_t(etherType);
    memcpy(out + 14, l3Payload, l3Len);

    // IOEthernetInterface::inputPacket() always takes ownership of pkt, even when returning 0.
    if (bsd->inputPacket(pkt, uint32_t(ethLen))) {
        ++rxDataDelivered;
        if (iwmBridgeValidUnicast(dst) &&
            memcmp(dst, address.octet, 6) == 0 &&
            iwmBridgeValidUnicast(src))
            notifyNativeDataPeer(src, false, ethLen, iwmBridgeNowUS());
    } else {
        ++rxDataDropped;
    }
}

IOReturn AirportItlwmIwmAWDLInterface::buildSyncProbe(mbuf_t *packet, uint64_t nowUS)
{
    if (!packet || *packet)
        return kIOReturnBadArgument;
    if (stopping || !interfaceEnabled || !syncEnabled)
        return kIOReturnNotReady;

    uint8_t receiver[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t subtype = 0;
    const uint8_t *tlvs = staticTemplate;
    size_t tlvsLen = staticTemplateLen;
    bool isUMI = false;
    bool isMI = false;

    if (umiReady && umiTemplateLen > 0 && itlAWDLUmiGo &&
        nowUS >= umiStoredUS && (nowUS - umiStoredUS) < 2000000ULL) {
        memcpy(receiver, umiPeer, 6);
        subtype = 3; // Master Indication
        tlvs = umiTemplate;
        tlvsLen = umiTemplateLen;
        umiReady = false;
        itlAWDLUmiPending = 0;
        isUMI = true;
        isMI = true;
    } else if ((itlAWDLForceMI || (probeSequence & 1U)) && miTemplateLen > 0) {
        subtype = 3; // Master Indication
        tlvs = miTemplate;
        tlvsLen = miTemplateLen;
        isMI = true;
    }

    const uint8_t activeCh = uint8_t(gIwmAwdlFixedChannel ? gIwmAwdlFixedChannel : (fixedChannel ? fixedChannel : 149U));
    const uint8_t activeClass = uint8_t(gIwmAwdlChannelClass);
    fixedChannel = activeCh;
    channelClass = activeClass;

    // Keep TLV 4 (73-byte SyncEngine layout) and TLV 18 strictly aligned to the live hardware
    // channel and width on both PSF and MI/UMI frames.
    const uint16_t awPeriod = uint16_t(syncParams.availability_window_period ?
                                       syncParams.availability_window_period : 16U);
    const uint16_t afPeriod = uint16_t(syncParams.synchronization_frame_period ?
                                       syncParams.synchronization_frame_period : 110U);
    const uint8_t presence = (presenceMode.mode >= 1U && presenceMode.mode <= 16U) ?
        uint8_t(presenceMode.mode) : 4U;
    const uint64_t awPeriodUS = uint64_t(awPeriod) * 1024ULL;
    const uint64_t eawUS = awPeriodUS * presence;
    const uint16_t awCounter = uint16_t(nowUS / awPeriodUS);
    const uint64_t untilNextEAWUS = eawUS - (nowUS % eawUS);
    const uint16_t nextWindowTU = uint16_t((untilNextEAWUS + 1023ULL) / 1024ULL);
    const uint8_t *masterAddr = iwmBridgeValidUnicast(electionParams.master) ?
        electionParams.master : address.octet;

    uint8_t tlvScratch[kMaxTemplateLen];
    size_t tlvUsed = 0;
    if (tlvs && tlvsLen <= sizeof(tlvScratch)) {
        memcpy(tlvScratch, tlvs, tlvsLen);
        tlvUsed = tlvsLen;
    }
    (void)iwmBridgeAppendTLV18(tlvScratch, &tlvUsed, sizeof(tlvScratch),
                               activeCh, activeClass, presence);

    uint8_t syncBytes[73];
    iwmBridgeEncodeScheduleTLV4(
        syncBytes,
        activeCh,
        activeClass,
        awPeriod,
        afPeriod,
        presence,
        masterAddr,
        nextWindowTU,
        awCounter);

    uint8_t scratch[2048];
    ItlAWDL::LocalFrame req = {};
    memcpy(req.source, address.octet, 6);
    memcpy(req.receiver, receiver, 6);
    req.subtype = subtype;
    req.sequence = uint16_t(probeSequence & 0x0fffU);
    req.phyTime = uint32_t(nowUS);
    req.targetTime = uint32_t(nowUS);
    req.sync = syncBytes;
    req.syncLength = sizeof(syncBytes);
    req.staticTLVs = tlvUsed ? tlvScratch : nullptr;
    req.staticLength = tlvUsed;

    size_t written = 0;
    ItlAWDL::BuildResult br = ItlAWDL::buildLocalFrame(req, scratch, sizeof(scratch), &written);
    if (br != ItlAWDL::BuildResult::Ready) {
        // Fallback to sync-only PSF if static template was rejected or oversize.
        req.subtype = 0;
        req.staticTLVs = nullptr;
        req.staticLength = 0;
        br = ItlAWDL::buildLocalFrame(req, scratch, sizeof(scratch), &written);
        if (br != ItlAWDL::BuildResult::Ready)
            return kIOReturnError;
        ++syncFallbackBuilt;
    } else if (isMI || isUMI) {
        ++syncMIBuilt;
    } else {
        ++syncPSFBuilt;
    }
    ++probeSequence;

    mbuf_t m = iwmBridgeAllocMbuf(written);
    if (!m)
        return kIOReturnNoMemory;
    memcpy(mbuf_data(m), scratch, written);
    *packet = m;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::submitOutputPackets()
{
    if (stopping || !bsd || !bsd->getIfnet())
        return kIOReturnNotReady;
    if (radio && radio->getMainWorkLoop() && !radio->getMainWorkLoop()->inGate()) {
        return radio->getMainCommandGate()->runAction(
            [](OSObject *, void *arg, void *, void *, void *) -> IOReturn {
                return static_cast<AirportItlwmIwmAWDLInterface *>(arg)->submitOutputPackets();
            }, this);
    }
    serviceTransmit();
    if (radio && radio->com.sc_awdl.enabled)
        radio->iwm_awdl_drain_tx(&radio->com, iwmBridgeNowUS(), true);
    return kIOReturnSuccess;
}

bool AirportItlwmIwmAWDLInterface::serviceTransmit()
{
    if (stopping || !bsd || !bsd->getIfnet())
        return false;
    while (txUsed < kTxRingCapacity) {
        mbuf_t pkt = nullptr;
        const IOReturn r = bsd->dequeueOutputPackets(1, &pkt);
        if (r != kIOReturnSuccess || !pkt)
            break;
        while (pkt && txUsed < kTxRingCapacity) {
            mbuf_t next = mbuf_nextpkt(pkt);
            mbuf_setnextpkt(pkt, nullptr);
            const size_t total = mbuf_pkthdr_len(pkt);
            if (total < 14 || total > kMaxEthFrameLen) {
                mbuf_freem(pkt);
                ++txDroppedCount;
            } else {
                size_t nullSeg = 0;
                const bool ok = iwmBridgeCopyMbuf(pkt, txRing[txTail].bytes, total, &nullSeg);
                mbuf_freem(pkt);
                if (!ok) {
                    ++txDroppedCount;
                    if (txDroppedCount <= 8)
                        XYLog("[iwm-awdl] dropped malformed awdl tx mbuf total=%zu nullSeg=%zu\n", total, nullSeg);
                } else {
                    txRing[txTail].length = uint16_t(total);
                    txTail = (txTail + 1) % kTxRingCapacity;
                    ++txUsed;
                    ++txQueuedCount;
                }
            }
            pkt = next;
        }
        while (pkt) {
            mbuf_t next = mbuf_nextpkt(pkt);
            mbuf_freem(pkt);
            pkt = next;
        }
    }
    return txUsed > 0;
}

unsigned AirportItlwmIwmAWDLInterface::transmitQueuedCount() const
{
    return txUsed;
}

IOReturn AirportItlwmIwmAWDLInterface::buildTransmit(mbuf_t *packet)
{
    if (!packet || *packet)
        return kIOReturnBadArgument;
    if (txUsed == 0)
        return kIOReturnNotFound;

    const unsigned slotIdx = txHead;
    const size_t ethLen = txRing[slotIdx].length;
    if (ethLen < 14 || ethLen > kMaxEthFrameLen) {
        txRing[slotIdx].length = 0;
        txHead = (txHead + 1) % kTxRingCapacity;
        --txUsed;
        ++txDroppedCount;
        return kIOReturnBadArgument;
    }

    const uint8_t *ethBuf = txRing[slotIdx].bytes;
    uint8_t dstMac[6];
    memcpy(dstMac, ethBuf, 6);
    const uint8_t *src = ethBuf + 6;
    const uint16_t etherType = iwmBridgeBE16(ethBuf + 12);
    const uint8_t *l3 = ethBuf + 14;
    const size_t l3Len = ethLen - 14;

    uint8_t outFrame[1600];
    memset(outFrame, 0, 26);
    outFrame[0] = 0x88; // QoS Data
    outFrame[1] = 0x00;
    memcpy(outFrame + 4, dstMac, 6);
    memcpy(outFrame + 10, src, 6);
    memcpy(outFrame + 16, ItlIwmAC8260::kAwdlBssid, 6);
    iwmBridgePutLE16(outFrame + 22, uint16_t((dataSequence++ & 0x0fffU) << 4));
    outFrame[24] = 0x00; // TID 0 (BE)

    size_t bodyLen = 0;
    if (etherType == 0x86dd &&
        ItlAWDL::buildIPv6DataPayload(l3, l3Len, awdlDataSeq++, outFrame + 26,
                                      sizeof(outFrame) - 26, &bodyLen) == ItlAWDL::BuildResult::Ready) {
        // Encapsulated as standard Apple AWDL IPv6 LLC/SNAP payload.
    } else {
        if (26 + 16 + l3Len > sizeof(outFrame)) {
            txRing[slotIdx].length = 0;
            txHead = (txHead + 1) % kTxRingCapacity;
            --txUsed;
            ++txDroppedCount;
            return kIOReturnNoSpace;
        }
        static const uint8_t kAwdlPrefix[14] = {
            0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 0, 0, 0, 0
        };
        memcpy(outFrame + 26, kAwdlPrefix, sizeof(kAwdlPrefix));
        iwmBridgePutLE16(outFrame + 26 + 10, awdlDataSeq++);
        outFrame[26 + 14] = uint8_t(etherType >> 8);
        outFrame[26 + 15] = uint8_t(etherType);
        memcpy(outFrame + 26 + 16, l3, l3Len);
        bodyLen = 16 + l3Len;
    }

    // Slot bytes have been copied into outFrame; advance the FIFO before allocating/notifying.
    txRing[slotIdx].length = 0;
    txHead = (txHead + 1) % kTxRingCapacity;
    --txUsed;

    const size_t totalLen = 26 + bodyLen;
    mbuf_t outMbuf = iwmBridgeAllocMbuf(totalLen);
    if (!outMbuf) {
        ++txDroppedCount;
        return kIOReturnNoMemory;
    }
    memcpy(mbuf_data(outMbuf), outFrame, totalLen);
    ++txBuiltCount;
    if (iwmBridgeValidUnicast(dstMac))
        notifyNativeDataPeer(dstMac, true, ethLen, iwmBridgeNowUS());
    *packet = outMbuf;
    return kIOReturnSuccess;
}

// ---------------------------------------------------------------------------
// IO80211AWDLProtocol IOCTLs (gated + diagnosed)
// ---------------------------------------------------------------------------
const char *AirportItlwmIwmAWDLInterface::ioctlName(IoctlId id)
{
    static const char *const kNames[static_cast<unsigned>(IoctlId::Count)] = {
        "getSSID",
        "getCHANNEL",
        "getBSSID",
        "getSTATE",
        "getAWDL_SYNC_PARAMS",
        "getAWDL_SYNC_ENABLED",
        "getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS",
        "getAWDL_ELECTION_ID",
        "getAWDL_ELECTION_METRIC",
        "getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE",
        "getPEER_CACHE_MAXIMUM_SIZE",
        "getAWDL_MASTER_CHANNEL",
        "getAWDL_SYNC_STATE",
        "getAWDL_ELECTION_RSSI_THRESHOLDS",
        "getAWDL_PRESENCE_MODE",
        "getAWDL_ELECTION_PARAMS",
        "getAWDL_DEVICE_CAPABILITIES",
        "getAWDL_SECONDARY_MASTER_CHANNEL",
        "getAWDL_AF_TX_MODE",
        "getAWDL_MIN_RATE",
        "getAWDL_ENCRYPTION_TYPE",
        "getAWDL_TXCAL_PERIOD",
        "getAWDL_DEV_STATS",
        "getAWDL_DFSP_CONFIG",
        "getAWDL_CCA",
        "getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES",
        "getLLW_PARAMS",
        "setSSID",
        "setCHANNEL",
        "setAWDL_SYNC_PARAMS",
        "setAWDL_SYNC_ENABLED",
        "setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS",
        "setAWDL_ELECTION_ID",
        "setAWDL_BSSID",
        "setAWDL_ELECTION_METRIC",
        "setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE",
        "setAWDL_MASTER_CHANNEL",
        "setAWDL_SYNC_STATE",
        "setAWDL_ELECTION_RSSI_THRESHOLDS",
        "setAWDL_PRESENCE_MODE",
        "setPEER_CACHE_CONTROL",
        "setAWDL_OOB_REQUEST",
        "setAWDL_SYNC_FRAME_TEMPLATE",
        "setAWDL_ELECTION_PARAMS",
        "setAWDL_PEER_TRAFFIC_REGISTRATION",
        "setAWDL_SECONDARY_MASTER_CHANNEL",
        "setAWDL_AF_TX_MODE",
        "setAWDL_MIN_RATE",
        "setAWDL_ENCRYPTION_KEYS",
        "setAWDL_ENCRYPTION_TYPE",
        "setAWDL_OOB_AUTO_REQUEST",
        "setAWDL_TXCAL_PERIOD",
        "setAWDL_AWDL_ADVERTISERS",
        "setAWDL_DFSP_CONFIG",
        "setAWDL_DFSP_UCSA_CONFIG",
        "setCOMPANION_SKYWALK_IF_CREATE",
        "setAWDL_OOB_SEC_PAYLOAD_REQUEST",
        "setLLW_PARAMS",
        "setTX_RATE",
        "setP2P_COEX_PROTECTION",
        "setPSF_DWELL",
        "setAWDL_CONFIG",
        "setAWDL_RTG_PEER_STATS_CONFIG",
    };
    const unsigned idx = static_cast<unsigned>(id);
    return idx < static_cast<unsigned>(IoctlId::Count) ? kNames[idx] : "unknown";
}

void AirportItlwmIwmAWDLInterface::recordIoctl(IoctlId id, IOReturn ret)
{
    const unsigned idx = static_cast<unsigned>(id);
    const uint64_t bit = idx < 64U ? (uint64_t(1) << idx) : 0ULL;
    const bool newSeen = (ioctlSeen & bit) == 0;
    const bool newUnsup = (ret == kIOReturnUnsupported) && ((ioctlUnsupported & bit) == 0);
    const bool newFail = (ret != kIOReturnSuccess && ret != kIOReturnUnsupported) && ((ioctlFailed & bit) == 0);
    ++ioctlCalls;
    ioctlSeen |= bit;
    if (ret == kIOReturnUnsupported)
        ioctlUnsupported |= bit;
    else if (ret != kIOReturnSuccess)
        ioctlFailed |= bit;
    if (newSeen || newUnsup || newFail) {
        char last[96];
        snprintf(last, sizeof(last), "%s=0x%x", ioctlName(id), unsigned(ret));
        setProperty("IwmAWDLIoctlLast", last);
        if (newUnsup || newFail)
            XYLog("[iwm-awdl] ioctl %s -> 0x%x\n", ioctlName(id), unsigned(ret));
        publishDiag(true);
    }
}

IOReturn AirportItlwmIwmAWDLInterface::request(IoctlId id, void *data)
{
    if (!radio || stopping) {
        recordIoctl(id, kIOReturnNotReady);
        return kIOReturnNotReady;
    }
    if (!data) {
        recordIoctl(id, kIOReturnBadArgument);
        return kIOReturnBadArgument;
    }
    struct Args { IoctlId id; void *data; };
    Args args = { id, data };
    IOReturn ret = kIOReturnSuccess;
    if (radio->getMainWorkLoop() && !radio->getMainWorkLoop()->inGate()) {
        ret = radio->getMainCommandGate()->runAction(
            [](OSObject *, void *self, void *arg, void *, void *) -> IOReturn {
                auto *a = static_cast<Args *>(arg);
                return static_cast<AirportItlwmIwmAWDLInterface *>(self)->handle(a->id, a->data);
            }, this, &args);
    } else {
        ret = handle(id, data);
    }
    recordIoctl(id, ret);
    return ret;
}

IOReturn AirportItlwmIwmAWDLInterface::handleCompanionSkywalkCreate(
    apple80211_companion_skywalk_if_create *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (stopping)
        return kIOReturnNotReady;
    const bool nativeLLW = llwInterface && llwInterface->isSkywalkNative();
    if (data->action == 1) {
        if (!nativeLLW && !llwBSD)
            return kIOReturnNotReady;
        memset(data->bsd_name, 0, sizeof(data->bsd_name));
        ifnet_t ifp = nativeLLW ? llwInterface->getBSDInterface() : llwBSD->getIfnet();
        if (ifp) {
            snprintf(data->bsd_name, sizeof(data->bsd_name), "%s%u", ifnet_name(ifp), ifnet_unit(ifp));
        } else {
            const char *prefix = nativeLLW ? llwInterface->getBSDNamePrefix() : llwBSD->getNamePrefix();
            snprintf(data->bsd_name, sizeof(data->bsd_name), "%s0", prefix ? prefix : "llw");
        }
        llwActive = true;
        ++llwCreateRequests;
        if (llwInterface && ifp && !llwInterface->isEnabled())
            llwInterface->setInterfaceEnable(true);
        syncLLWLinkState();
        if (timer)
            timer->setTimeoutMS(1);
        XYLog("[iwm-awdl] companion create action=1 bsd=%s native=%d\n",
              data->bsd_name, nativeLLW ? 1 : 0);
        return kIOReturnSuccess;
    }
    if (data->action == 0) {
        llwActive = false;
        llwLinkUp = false;
        llwParamsEnabled = false;
        ++llwDestroyRequests;
        if (llwInterface)
            llwInterface->setInterfaceEnable(false);
        if (llwBSD) {
            llwBSD->stopOutputThread();
            if (llwBSD->getIfnet())
                llwBSD->setLinkState(kIO80211NetworkLinkDown);
        }
        XYLog("[iwm-awdl] companion create action=0\n");
        return kIOReturnSuccess;
    }
    return kIOReturnBadArgument;
}

IOReturn AirportItlwmIwmAWDLInterface::handleGetLLWParams(apple80211_llw_params *out)
{
    if (!out)
        return kIOReturnBadArgument;
    ++llwParamsGetCalls;
    *out = llwParams;
    if (!llwParamsConfigured)
        out->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::handleSetLLWParams(const apple80211_llw_params *in)
{
    if (!in)
        return kIOReturnBadArgument;
    ++llwParamsSetCalls;
    llwParams = *in;
    llwParamsConfigured = true;
    llwParamsEnabled = in->enable != 0;
    if (llwParamsEnabled && !stopping && timer)
        timer->setTimeoutMS(1);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::handle(IoctlId id, void *data)
{
    switch (id) {
    case IoctlId::getSSID: {
        auto *d = static_cast<apple80211_ssid_data *>(data);
        *d = {}; d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setSSID: {
        auto *d = static_cast<apple80211_ssid_data *>(data);
        return d->ssid_len ? kIOReturnUnsupported : kIOReturnSuccess;
    }
    case IoctlId::getCHANNEL: {
        auto *d = static_cast<apple80211_channel_data *>(data);
        *d = {};
        d->version = d->channel.version = APPLE80211_VERSION;
        d->channel.channel = fixedChannel ? fixedChannel : 149U;
        d->channel.flags = d->channel.channel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
        if (channelClass == 128U)
            d->channel.flags |= APPLE80211_C_FLAG_80MHZ;
        return kIOReturnSuccess;
    }
    case IoctlId::setCHANNEL: {
        const auto *d = static_cast<const apple80211_channel_data *>(data);
        if (d->channel.channel > 0 && d->channel.channel < 256U) {
            fixedChannel = d->channel.channel;
            gIwmAwdlFixedChannel = fixedChannel;
        }
        return kIOReturnSuccess;
    }
    case IoctlId::getBSSID: {
        auto *d = static_cast<apple80211_bssid_data *>(data);
        *d = {}; d->version = APPLE80211_VERSION;
        memcpy(d->bssid.octet, ItlIwmAC8260::kAwdlBssid, 6);
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_BSSID: {
        auto *d = static_cast<apple80211_awdl_bssid *>(data);
        return memcmp(d->bssid, ItlIwmAC8260::kAwdlBssid, 6) == 0 ?
            kIOReturnSuccess : kIOReturnUnsupported;
    }
    case IoctlId::getSTATE: {
        auto *d = static_cast<apple80211_state_data *>(data);
        *d = {}; d->version = APPLE80211_VERSION;
        d->state = (interfaceEnabled && linkUp) ? IEEE80211_S_RUN : IEEE80211_S_INIT;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_SYNC_PARAMS: {
        auto *d = static_cast<apple80211_awdl_sync_params *>(data);
        *d = syncParams;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_SYNC_PARAMS: {
        const auto *d = static_cast<const apple80211_awdl_sync_params *>(data);
        if (!d->availability_window_length || !d->availability_window_period ||
            !d->extension_length || !d->synchronization_frame_period)
            return kIOReturnBadArgument;
        syncParams = *d;
        syncParams.version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_SYNC_ENABLED: {
        auto *d = static_cast<apple80211_awdl_sync_enabled *>(data);
        *d = {}; d->version = APPLE80211_VERSION;
        d->enabled = (interfaceEnabled && syncEnabled) ? 1 : 0;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_SYNC_ENABLED: {
        const auto *d = static_cast<const apple80211_awdl_sync_enabled *>(data);
        syncEnabled = (d->enabled != 0);
        itlAWDLSyncOn = (interfaceEnabled && syncEnabled) ? 1U : 0U;
        if (syncEnabled && interfaceEnabled) {
            updateLinkState(true);
            if (timer)
                timer->setTimeoutMS(1);
        } else if (!syncEnabled) {
            postNativeWindowEnd(iwmBridgeNowUS());
            syncNativeReady(false);
        }
        XYLog("[iwm-awdl] setAWDL_SYNC_ENABLED=%u active=%u ch=%u ifEn=%d\n",
              d->enabled, itlAWDLSyncOn, fixedChannel, interfaceEnabled ? 1 : 0);
        publishDiag(true);
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS: {
        auto *d = static_cast<apple80211_awdl_extension_state_machine_parameter *>(data);
        *d = extParams;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS: {
        extParams = *static_cast<const apple80211_awdl_extension_state_machine_parameter *>(data);
        extParams.version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_ELECTION_ID: {
        auto *d = static_cast<apple80211_awdl_election_id *>(data);
        *d = electionId;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_ELECTION_ID: {
        const auto *d = static_cast<const apple80211_awdl_election_id *>(data);
        electionId = *d;
        itlAWDLSelfElectionId = d->election_id;
        itlAWDLSelfElectionIdKnown = 1;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_ELECTION_METRIC: {
        auto *d = static_cast<apple80211_awdl_election_metric *>(data);
        *d = electionMetric;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_ELECTION_METRIC: {
        const auto *d = static_cast<const apple80211_awdl_election_metric *>(data);
        electionMetric = *d;
        itlAWDLSelfMetric = d->metric;
        itlAWDLSelfKnown = 1;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE: {
        ++seqGetCalls;
        auto *d = static_cast<apple80211_awdl_sync_channel_sequence *>(data);
        if (nativeSequenceValid) {
            *d = nativeSequence;
            return kIOReturnSuccess;
        }
        *d = channelSequence;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE: {
        ++seqSetCalls;
        const auto *d = static_cast<const apple80211_awdl_sync_channel_sequence *>(data);
        channelSequence = *d;
        nativeSequence = *d;
        nativeSequenceValid = true;
        XYLog("[iwm-awdl] setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE len=%u enc=%u step=%u\n",
              d->length, d->encoding, d->step_count);
        return kIOReturnSuccess;
    }
    case IoctlId::getPEER_CACHE_MAXIMUM_SIZE: {
        auto *d = static_cast<apple80211_peer_cache_maximum_size *>(data);
        *d = {}; d->version = APPLE80211_VERSION; d->max_peers = 32;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_MASTER_CHANNEL: {
        auto *d = static_cast<apple80211_awdl_master_channel *>(data);
        *d = masterChannel;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_MASTER_CHANNEL: {
        const auto *d = static_cast<const apple80211_awdl_master_channel *>(data);
        if (d->master_channel)
            masterChannel = *d;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_SECONDARY_MASTER_CHANNEL: {
        auto *d = static_cast<apple80211_awdl_secondary_master_channel *>(data);
        *d = secondaryMasterChannel;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_SECONDARY_MASTER_CHANNEL: {
        secondaryMasterChannel = *static_cast<const apple80211_awdl_secondary_master_channel *>(data);
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_SYNC_STATE: {
        auto *d = static_cast<apple80211_awdl_sync_state *>(data);
        *d = syncState;
        d->version = APPLE80211_VERSION;
        d->state = (interfaceEnabled && syncEnabled) ? 1 : syncState.state;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_SYNC_STATE: {
        syncState = *static_cast<const apple80211_awdl_sync_state *>(data);
        syncState.version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_ELECTION_RSSI_THRESHOLDS: {
        auto *d = static_cast<apple80211_awdl_election_rssi_thresholds *>(data);
        *d = rssiThresholds;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_ELECTION_RSSI_THRESHOLDS: {
        const auto *d = static_cast<const apple80211_awdl_election_rssi_thresholds *>(data);
        rssiThresholds = *d;
        itlAWDLElectionRssiFromMacOS = d->sync_edge ? d->sync_edge : d->range_close;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_PRESENCE_MODE: {
        auto *d = static_cast<apple80211_awdl_presence_mode *>(data);
        *d = presenceMode;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_PRESENCE_MODE: {
        presenceMode = *static_cast<const apple80211_awdl_presence_mode *>(data);
        presenceMode.version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_ELECTION_PARAMS: {
        auto *d = static_cast<apple80211_awdl_election_params *>(data);
        *d = electionParams;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_ELECTION_PARAMS: {
        const auto *d = static_cast<const apple80211_awdl_election_params *>(data);
        electionParams = *d;
        itlAWDLMacChoice.valid = true;
        itlAWDLMacChoice.atUS = iwmBridgeNowUS();
        itlAWDLMacChoice.hopCount = d->distance;
        itlAWDLMacChoice.rootMetric = d->master_metric;
        itlAWDLMacChoice.selfMetric = d->self_metric;
        itlAWDLMacChoice.electionId = d->election_id;
        memcpy(itlAWDLMacChoice.root, d->master, 6);
        itlAWDLMacChoiceVersion = itlAWDLMacChoiceVersion + 1;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_AF_TX_MODE: {
        auto *d = static_cast<apple80211_awdl_af_tx_mode *>(data);
        *d = afTxMode;
        d->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_AF_TX_MODE: {
        afTxMode = *static_cast<const apple80211_awdl_af_tx_mode *>(data);
        afTxMode.version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_MIN_RATE: {
        auto *d = static_cast<apple80211_awdl_min_rate *>(data);
        *d = {}; d->version = APPLE80211_VERSION; d->min_rate = minRateMbps;
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_MIN_RATE: {
        const auto *d = static_cast<const apple80211_awdl_min_rate *>(data);
        if (d->min_rate)
            minRateMbps = d->min_rate;
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES: {
        auto *d = static_cast<apple80211_awdl_cap *>(data);
        *d = {}; d->version = APPLE80211_VERSION; d->length = sizeof(*d);
        return kIOReturnSuccess;
    }
    case IoctlId::getLLW_PARAMS:
        return handleGetLLWParams(static_cast<apple80211_llw_params *>(data));
    case IoctlId::setLLW_PARAMS:
        return handleSetLLWParams(static_cast<const apple80211_llw_params *>(data));
    case IoctlId::setPEER_CACHE_CONTROL: {
        const auto *d = static_cast<const apple80211_peer_cache_control *>(data);
        if (!iwmBridgeValidUnicast(d->address))
            return kIOReturnBadArgument;
        apple80211_peer_cache_control reply = *d;
        reply.version = APPLE80211_VERSION;
        if (d->operation == 0 || d->operation == 6)
            reply.operation = 1;
        else if (d->operation == 2)
            reply.operation = 3;
        else
            return kIOReturnSuccess;
        if (auto *ctrl = getController())
            ctrl->postMessage(this, APPLE80211_M_PEER_CACHE_CONTROL, &reply, sizeof(reply), true);
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_SYNC_FRAME_TEMPLATE: {
        const auto *d = static_cast<const apple80211_awdl_sync_frame_template *>(data);
        if (d->payload_len > kMaxTemplateLen || (!d->payload && d->payload_len))
            return kIOReturnBadArgument;
        const auto *bytes = static_cast<const uint8_t *>(d->payload);
        size_t psfUsed = 0, miUsed = 0;
        for (size_t at = 0; at + 3 <= d->payload_len;) {
            const size_t tlvLen = iwmBridgeLE16(bytes + at + 1);
            const size_t total = 3 + tlvLen;
            if (at + total > d->payload_len)
                return kIOReturnBadArgument;
            const uint8_t type = bytes[at];
            // Strip macOS sync (4), legacy chanseq (2), chanseq (18), and chanseq ext (32);
            // buildSyncProbe emits a matching 73-byte TLV 4 + TLV 18 for the live hardware channel/width.
            if (type != 4 && type != 2 && type != 18 && type != 32 && miUsed + total <= kMaxTemplateLen) {
                memcpy(miTemplate + miUsed, bytes + at, total);
                miUsed += total;
            }
            if (type != 4 && type != 2 && type != 5 && type != 18 && type != 24 && type != 21 &&
                type != 32 && psfUsed + total <= kMaxTemplateLen) {
                memcpy(staticTemplate + psfUsed, bytes + at, total);
                psfUsed += total;
            }
            at += total;
        }
        miTemplateLen = miUsed;
        staticTemplateLen = psfUsed;
        itlAWDLTemplateChangeUS = iwmBridgeNowUS();
        return kIOReturnSuccess;
    }
    case IoctlId::setAWDL_OOB_REQUEST: {
        const auto *d = static_cast<const apple80211_awdl_oob_request *>(data);
        if (!d->data || d->data_len == 0 || d->data_len > kMaxTemplateLen)
            return kIOReturnSuccess;
        if (d->destination[0] & 1)
            return kIOReturnSuccess;
        size_t used = 0;
        for (size_t at = 0; at + 3 <= d->data_len;) {
            const size_t tlvLen = iwmBridgeLE16(d->data + at + 1);
            const size_t total = 3 + tlvLen;
            if (at + total > d->data_len)
                break;
            const uint8_t type = d->data[at];
            if (type != 4 && type != 2 && type != 18 && type != 32 && used + total <= kMaxTemplateLen) {
                memcpy(umiTemplate + used, d->data + at, total);
                used += total;
            }
            at += total;
        }
        if (used > 0) {
            umiTemplateLen = used;
            memcpy(umiPeer, d->destination, 6);
            umiStoredUS = iwmBridgeNowUS();
            umiReady = true;
            itlAWDLUmiPending = 1;
            itlAWDLTemplateChangeUS = umiStoredUS;
        }
        return kIOReturnSuccess;
    }
    case IoctlId::setCOMPANION_SKYWALK_IF_CREATE:
        return handleCompanionSkywalkCreate(static_cast<apple80211_companion_skywalk_if_create *>(data));
    case IoctlId::setAWDL_PEER_TRAFFIC_REGISTRATION: {
        const auto *raw = static_cast<const uint8_t *>(data);
        const uint32_t nameLen = uint32_t(raw[0x0c]) | (uint32_t(raw[0x0d]) << 8) |
                                 (uint32_t(raw[0x0e]) << 16) | (uint32_t(raw[0x0f]) << 24);
        if (nameLen > 152U)
            return kIOReturnBadArgument;
        const uint32_t activeFlag = uint32_t(raw[0xa8]) | (uint32_t(raw[0xa9]) << 8) |
                                    (uint32_t(raw[0xaa]) << 16) | (uint32_t(raw[0xab]) << 24);
        if (activeFlag && radio) {
            radio->com.sc_awdl.last_tx_req_us = iwmBridgeNowUS();
            if (radio->com.sc_awdl_to)
                timeout_add_msec(&radio->com.sc_awdl_to, 1);
            if (timer)
                timer->setTimeoutMS(1);
        }
        return kIOReturnSuccess;
    }
    case IoctlId::getAWDL_TXCAL_PERIOD:
    case IoctlId::setAWDL_TXCAL_PERIOD:
    case IoctlId::setAWDL_ENCRYPTION_TYPE:
    case IoctlId::setAWDL_ENCRYPTION_KEYS:
    case IoctlId::setAWDL_DFSP_CONFIG:
    case IoctlId::setAWDL_DFSP_UCSA_CONFIG:
    case IoctlId::setAWDL_OOB_AUTO_REQUEST:
    case IoctlId::setAWDL_AWDL_ADVERTISERS:
    case IoctlId::setTX_RATE:
    case IoctlId::setP2P_COEX_PROTECTION:
    case IoctlId::setPSF_DWELL:
    case IoctlId::setAWDL_CONFIG:
    case IoctlId::setAWDL_RTG_PEER_STATS_CONFIG:
        return kIOReturnSuccess;
    case IoctlId::getAWDL_DEVICE_CAPABILITIES:
    case IoctlId::getAWDL_ENCRYPTION_TYPE:
    case IoctlId::getAWDL_DEV_STATS:
    case IoctlId::getAWDL_DFSP_CONFIG:
    case IoctlId::getAWDL_CCA:
    case IoctlId::setAWDL_OOB_SEC_PAYLOAD_REQUEST:
    default:
        return kIOReturnUnsupported;
    }
}

IOReturn AirportItlwmIwmAWDLInterface::getSSID(apple80211_ssid_data *d) { return request(IoctlId::getSSID, d); }
IOReturn AirportItlwmIwmAWDLInterface::setSSID(apple80211_ssid_data *d) { return request(IoctlId::setSSID, d); }
IOReturn AirportItlwmIwmAWDLInterface::getCHANNEL(apple80211_channel_data *d) { return request(IoctlId::getCHANNEL, d); }
IOReturn AirportItlwmIwmAWDLInterface::setCHANNEL(apple80211_channel_data *d) { return request(IoctlId::setCHANNEL, d); }
IOReturn AirportItlwmIwmAWDLInterface::getBSSID(apple80211_bssid_data *d) { return request(IoctlId::getBSSID, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_BSSID(apple80211_awdl_bssid *d) { return request(IoctlId::setAWDL_BSSID, d); }
IOReturn AirportItlwmIwmAWDLInterface::getSTATE(apple80211_state_data *d) { return request(IoctlId::getSTATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) { return request(IoctlId::getAWDL_SYNC_PARAMS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) { return request(IoctlId::setAWDL_SYNC_PARAMS, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) { return request(IoctlId::getAWDL_SYNC_ENABLED, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) { return request(IoctlId::setAWDL_SYNC_ENABLED, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) { return request(IoctlId::getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) { return request(IoctlId::setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_ID(apple80211_awdl_election_id *d) { return request(IoctlId::getAWDL_ELECTION_ID, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_ID(apple80211_awdl_election_id *d) { return request(IoctlId::setAWDL_ELECTION_ID, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) { return request(IoctlId::getAWDL_ELECTION_METRIC, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) { return request(IoctlId::setAWDL_ELECTION_METRIC, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) { return request(IoctlId::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) { return request(IoctlId::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *d) { return request(IoctlId::getPEER_CACHE_MAXIMUM_SIZE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) { return request(IoctlId::getAWDL_MASTER_CHANNEL, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) { return request(IoctlId::setAWDL_MASTER_CHANNEL, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) { return request(IoctlId::getAWDL_SECONDARY_MASTER_CHANNEL, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) { return request(IoctlId::setAWDL_SECONDARY_MASTER_CHANNEL, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) { return request(IoctlId::getAWDL_SYNC_STATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) { return request(IoctlId::setAWDL_SYNC_STATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) { return request(IoctlId::getAWDL_ELECTION_RSSI_THRESHOLDS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) { return request(IoctlId::setAWDL_ELECTION_RSSI_THRESHOLDS, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) { return request(IoctlId::getAWDL_PRESENCE_MODE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) { return request(IoctlId::setAWDL_PRESENCE_MODE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) { return request(IoctlId::getAWDL_ELECTION_PARAMS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) { return request(IoctlId::setAWDL_ELECTION_PARAMS, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities *d) { return request(IoctlId::getAWDL_DEVICE_CAPABILITIES, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) { return request(IoctlId::getAWDL_AF_TX_MODE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) { return request(IoctlId::setAWDL_AF_TX_MODE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_MIN_RATE(apple80211_awdl_min_rate *d) { return request(IoctlId::getAWDL_MIN_RATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_MIN_RATE(apple80211_awdl_min_rate *d) { return request(IoctlId::setAWDL_MIN_RATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d) { return request(IoctlId::getAWDL_ENCRYPTION_TYPE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d) { return request(IoctlId::setAWDL_ENCRYPTION_TYPE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ENCRYPTION_KEYS(apple80211_key *d) { return request(IoctlId::setAWDL_ENCRYPTION_KEYS, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *d) { return request(IoctlId::getAWDL_TXCAL_PERIOD, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *d) { return request(IoctlId::setAWDL_TXCAL_PERIOD, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_DEV_STATS(apple80211_awdl_dev_stats *d) { return request(IoctlId::getAWDL_DEV_STATS, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *d) { return request(IoctlId::getAWDL_DFSP_CONFIG, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *d) { return request(IoctlId::setAWDL_DFSP_CONFIG, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config *d) { return request(IoctlId::setAWDL_DFSP_UCSA_CONFIG, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_CCA(apple80211_awdl_cca *d) { return request(IoctlId::getAWDL_CCA, d); }
IOReturn AirportItlwmIwmAWDLInterface::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *d) { return request(IoctlId::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES, d); }
IOReturn AirportItlwmIwmAWDLInterface::getLLW_PARAMS(apple80211_llw_params *d) { return request(IoctlId::getLLW_PARAMS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setLLW_PARAMS(apple80211_llw_params *d) { return request(IoctlId::setLLW_PARAMS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setPEER_CACHE_CONTROL(apple80211_peer_cache_control *d) { return request(IoctlId::setPEER_CACHE_CONTROL, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *d) { return request(IoctlId::setAWDL_SYNC_FRAME_TEMPLATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *d) { return request(IoctlId::setAWDL_OOB_REQUEST, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *d) { return request(IoctlId::setAWDL_OOB_AUTO_REQUEST, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *d) { return request(IoctlId::setAWDL_PEER_TRAFFIC_REGISTRATION, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *d) { return request(IoctlId::setAWDL_AWDL_ADVERTISERS, d); }
IOReturn AirportItlwmIwmAWDLInterface::setCOMPANION_SKYWALK_IF_CREATE(apple80211_companion_skywalk_if_create *d) { return request(IoctlId::setCOMPANION_SKYWALK_IF_CREATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_OOB_SEC_PAYLOAD_REQUEST(apple80211_awdl_af_sec_payload_request *d) { return request(IoctlId::setAWDL_OOB_SEC_PAYLOAD_REQUEST, d); }
IOReturn AirportItlwmIwmAWDLInterface::setTX_RATE(apple80211_tx_rate *d) { return request(IoctlId::setTX_RATE, d); }
IOReturn AirportItlwmIwmAWDLInterface::setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *d) { return request(IoctlId::setP2P_COEX_PROTECTION, d); }
IOReturn AirportItlwmIwmAWDLInterface::setPSF_DWELL(apple80211_awdl_psf_dwell_params *d) { return request(IoctlId::setPSF_DWELL, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_CONFIG(apple80211_awdl_config_request *d) { return request(IoctlId::setAWDL_CONFIG, d); }
IOReturn AirportItlwmIwmAWDLInterface::setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *d) { return request(IoctlId::setAWDL_RTG_PEER_STATS_CONFIG, d); }

// ---------------------------------------------------------------------------
// AirportItlwm lifecycle helpers for ItlIwm AWDL (strictly -iwmawdltest)
// ---------------------------------------------------------------------------
bool AirportItlwm::startIwmAWDLInterface()
{
    if (!itlAWDLBuildAllowed() || iwmAWDLInterface || !OSDynamicCast(ItlIwm, fHalService))
        return false;
    ether_addr mac;
    memcpy(mac.octet, fHalService->get80211Controller()->ic_myaddr, 6);
    mac.octet[0] = (mac.octet[0] & 0xfc) | 2;
    mac.octet[5] ^= 0x80;

    IOSkywalkEthernetInterface::RegistrationInfo info = {};
    iwmAWDLInterface = new AirportItlwmIwmAWDLInterface;
    if (!iwmAWDLInterface || !iwmAWDLInterface->init(this, &mac, APPLE80211_VIF_AWDL, "awdl"))
        goto fail;
    if (!iwmAWDLInterface->attach(this))
        goto fail;
    awdlAttached = attachInterface(iwmAWDLInterface, this);
    if (!awdlAttached || !iwmAWDLInterface->initRegistrationInfo(&info, 1, sizeof(info)))
        goto fail;
    iwmAWDLInterface->mExpansionData->fRegistrationInfo =
        static_cast<IOSkywalkNetworkInterface::RegistrationInfo *>(IOMalloc(sizeof(info)));
    iwmAWDLInterface->mExpansionData2->fRegistrationInfo =
        static_cast<IOSkywalkEthernetInterface::RegistrationInfo *>(IOMalloc(sizeof(info)));
    if (!iwmAWDLInterface->mExpansionData->fRegistrationInfo ||
        !iwmAWDLInterface->mExpansionData2->fRegistrationInfo)
        goto fail;
    memcpy(iwmAWDLInterface->mExpansionData->fRegistrationInfo, &info, sizeof(info));
    memcpy(iwmAWDLInterface->mExpansionData2->fRegistrationInfo, &info, sizeof(info));
    iwmAWDLInterface->setInterfaceId(2);
    iwmAWDLInterface->deferBSDAttach(true);
    awdlStarted = iwmAWDLInterface->start(this);
    if (!awdlStarted)
        goto fail;
    creatingAWDL = true;
    if (!IONetworkController::attachInterface(reinterpret_cast<IONetworkInterface **>(&awdlBSD), false)) {
        creatingAWDL = false;
        goto fail;
    }
    creatingAWDL = false;
    iwmAWDLInterface->bindBSD(awdlBSD);
    // Registration is deferred until startIwmLLWInterface binds llw0, preventing
    // wifip2pd from issuing companion creation before llw0 is ready.
    XYLog("[iwm-awdl] attached awdl0 for ItlIwm (-iwmawdltest active)\n");
    return true;
fail:
    XYLog("[iwm-awdl] failed to attach awdl0 for ItlIwm\n");
    stopIwmAWDLInterface();
    return false;
}

bool AirportItlwm::startIwmLLWInterface()
{
    if (!iwmAWDLInterface || llwInterface)
        return false;
    ether_addr mac = {};
    if (iwmAWDLInterface->getHardwareAddress(&mac) != kIOReturnSuccess)
        return false;
    llwInterface = new AirportItlwmLLWInterface;
    if (!llwInterface || !llwInterface->initWithIwmAWDL(this, iwmAWDLInterface, &mac))
        goto fail;
    if (!llwInterface->attach(this))
        goto fail;
    llwAttached = attachInterface(llwInterface, this);
    if (!llwAttached)
        goto fail;
    llwInterface->setInterfaceId(3);
    llwInterface->setCompanionInterfaceId(2);
    llwInterface->deferBSDAttach(false);
    llwStarted = llwInterface->start(this);
    if (!llwStarted)
        goto fail;
    llwRegThreadCall = thread_call_allocate(completeIwmLLWRegistrationCall, this);
    if (!llwRegThreadCall)
        goto fail;
    iwmAWDLInterface->setCompanionLowLatencySkywalkInterface(llwInterface);
    iwmAWDLInterface->bindLLW(llwInterface, nullptr);
    llwStopping = false;
    llwRegScheduled = false;
    // Defer llw0 Skywalk/BSD registration until awdl0 completes attachToDataLinkLayer
    // so awdl0 always owns the lower ifindex ahead of llw0.
    llwRegDeferred = true;
    XYLog("[iwm-awdl] prepared companion llw0 (deferred registration)\n");
    return true;
fail:
    XYLog("[iwm-awdl] failed to prepare companion llw0\n");
    stopIwmLLWInterface();
    return false;
}

void AirportItlwm::completeIwmLLWRegistrationCall(thread_call_param_t param0, thread_call_param_t)
{
    auto *self = static_cast<AirportItlwm *>(param0);
    if (!self)
        return;
    self->completeIwmLLWRegistration();
    self->release();
}

void AirportItlwm::completeIwmLLWRegistration()
{
    if (__atomic_load_n(&llwStopping, __ATOMIC_ACQUIRE) || !llwInterface || !iwmAWDLInterface)
        return;
    bool attached = false;
    if (llwInterface->registerSkywalk(getWorkLoop())) {
        attached = true;
        if (!__atomic_load_n(&llwStopping, __ATOMIC_ACQUIRE))
            llwInterface->registerService();
    } else if (!__atomic_load_n(&llwStopping, __ATOMIC_ACQUIRE)) {
        // Fallback to legacy Ethernet interface only if native Skywalk registration fails.
        IOSkywalkEthernetInterface::RegistrationInfo info = {};
        if (llwInterface->initRegistrationInfo(&info, 1, sizeof(info))) {
            const uint32_t subFamily = 3; // IFNET_SUBFAMILY_WIFI
            memcpy(info.bytes + 0x0c, &subFamily, sizeof(subFamily));
            llwInterface->mExpansionData->fRegistrationInfo =
                static_cast<IOSkywalkNetworkInterface::RegistrationInfo *>(IOMalloc(sizeof(info)));
            llwInterface->mExpansionData2->fRegistrationInfo =
                static_cast<IOSkywalkEthernetInterface::RegistrationInfo *>(IOMalloc(sizeof(info)));
            if (llwInterface->mExpansionData->fRegistrationInfo &&
                llwInterface->mExpansionData2->fRegistrationInfo) {
                memcpy(llwInterface->mExpansionData->fRegistrationInfo, &info, sizeof(info));
                memcpy(llwInterface->mExpansionData2->fRegistrationInfo, &info, sizeof(info));
                llwInterface->deferBSDAttach(true);
                creatingLLW = true;
                const bool ok = IONetworkController::attachInterface(
                    reinterpret_cast<IONetworkInterface **>(&llwBSD), false);
                creatingLLW = false;
                if (ok && llwBSD) {
                    iwmAWDLInterface->bindLLW(llwInterface, llwBSD);
                    if (!__atomic_load_n(&llwStopping, __ATOMIC_ACQUIRE))
                        llwBSD->registerService();
                    attached = true;
                }
            }
        }
    }
    if (!__atomic_load_n(&llwStopping, __ATOMIC_ACQUIRE)) {
        setProperty("LLWInterfaceAttached", attached);
        XYLog("[iwm-awdl] companion llw0 registration complete attached=%d; registering awdl0\n",
              attached ? 1 : 0);
        iwmAWDLInterface->registerService();
    }
}

void AirportItlwm::stopIwmLLWInterface()
{
    thread_call_t call = nullptr;
    if (_fCommandGate) {
        _fCommandGate->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                auto *self = static_cast<AirportItlwm *>(arg0);
                auto *out = static_cast<thread_call_t *>(arg1);
                __atomic_store_n(&self->llwStopping, true, __ATOMIC_RELEASE);
                self->llwRegDeferred = false;
                self->llwRegScheduled = false;
                *out = self->llwRegThreadCall;
                self->llwRegThreadCall = nullptr;
                return kIOReturnSuccess;
            },
            this, &call);
    } else {
        __atomic_store_n(&llwStopping, true, __ATOMIC_RELEASE);
        llwRegDeferred = false;
        llwRegScheduled = false;
        call = llwRegThreadCall;
        llwRegThreadCall = nullptr;
    }
    if (call) {
        if (thread_call_cancel_wait(call))
            release();
        thread_call_free(call);
    }
    if (iwmAWDLInterface) {
        iwmAWDLInterface->bindLLW(nullptr, nullptr);
        iwmAWDLInterface->setCompanionLowLatencySkywalkInterface(nullptr);
    }
    if (llwInterface)
        llwInterface->deregisterSkywalk();
    if (llwStarted && llwInterface) {
        llwInterface->stop(this);
        llwStarted = false;
    }
    if (llwBSD) {
        llwBSD->stopOutputThread();
        IONetworkController::detachInterface(llwBSD);
        OSSafeReleaseNULL(llwBSD);
    }
    if (llwInterface) {
        if (llwAttached)
            detachInterface(llwInterface, true);
        else if (llwInterface->getProvider() == this)
            llwInterface->detach(this);
        llwAttached = false;
        OSSafeReleaseNULL(llwInterface);
    }
}

void AirportItlwm::stopIwmAWDLInterface()
{
    if (awdlStarted && iwmAWDLInterface) {
        iwmAWDLInterface->stop(this);
        awdlStarted = false;
    }
    if (awdlBSD) {
        awdlBSD->stopOutputThread();
        if (iwmAWDLInterface)
            iwmAWDLInterface->bindBSD(nullptr);
        IONetworkController::detachInterface(awdlBSD);
        OSSafeReleaseNULL(awdlBSD);
    }
    if (iwmAWDLInterface) {
        if (awdlAttached)
            detachInterface(iwmAWDLInterface, true);
        else if (iwmAWDLInterface->getProvider() == this)
            iwmAWDLInterface->detach(this);
        awdlAttached = false;
        OSSafeReleaseNULL(iwmAWDLInterface);
    }
}

#endif
