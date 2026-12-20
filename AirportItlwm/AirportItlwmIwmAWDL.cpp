// SPDX-License-Identifier: GPL-2.0-or-later
#include "AirportItlwmIwmAWDL.hpp"
#if defined(AIRPORT_WCL) && __IO80211_TARGET == __MAC_15_2

#include "AirportItlwmV2.hpp"
#include "AirportItlwmEthernetInterface.hpp"
#include "ItlIwm.hpp"
#include <AWDLFrameBuilder.hpp>
#include <AWDLFrameParser.hpp>
#include <AWDLDataPayload.hpp>
#include <AWDLElection.hpp>
#include <ItlIwmHelpers.hpp>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <sys/kpi_mbuf.h>
#include <net/ethernet.h>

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
    if (mbuf_allocpacket(MBUF_DONTWAIT, len, nullptr, &m) != 0 || !m)
        return nullptr;
    mbuf_setlen(m, len);
    mbuf_pkthdr_setlen(m, len);
    return m;
}

static void iwmBridgeEncodeScheduleTLV4(uint8_t sync[27], uint8_t channel, uint8_t classCode,
                                        uint16_t awPeriod, uint16_t afPeriod,
                                        const uint8_t masterAddr[6], uint8_t slotCount,
                                        uint16_t remainingAW)
{
    memset(sync, 0, 27);
    sync[0] = channel;                      // next channel
    iwmBridgePutLE16(sync + 1, remainingAW); // tx down counter
    sync[3] = channel;                      // master channel
    sync[4] = 0x10;                         // version 1.0
    iwmBridgePutLE16(sync + 5, awPeriod ? awPeriod : 16U);
    iwmBridgePutLE16(sync + 7, afPeriod ? afPeriod : 110U);
    sync[9] = 0x03;                         // flags
    sync[10] = 0;                           // reserved
    sync[11] = classCode;                   // channel class (0=20MHz, 128=80MHz)
    sync[12] = slotCount ? slotCount : 16U;
    iwmBridgePutLE16(sync + 15, remainingAW);
    if (masterAddr)
        memcpy(sync + 21, masterAddr, 6);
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
    return (ic->ic_txstream >= 2) ? 2 : 1;
}

static AirportItlwmIwmAWDLInterface *iwmAWDLFromOwner(IOEthernetController *owner)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->iwmAWDLInterface : nullptr;
}

IOReturn itlAWDLReceiveAction(IOEthernetController *owner, mbuf_t packet, size_t frameLength,
                              uint32_t channel, int32_t rssi)
{
    auto *iface = iwmAWDLFromOwner(owner);
    if (!iface) {
        if (packet)
            mbuf_freem(packet);
        return kIOReturnNotReady;
    }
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
    timer = nullptr;
    interfaceEnabled = false;
    linkUp = false;
    nativeSyncReady = false;
    stopping = false;
    reportedLinkQuality = -2;
    syncEnabled = false;
    fixedChannel = gIwmAwdlFixedChannel;
    channelClass = gIwmAwdlChannelClass;
    syncParams = {};
    syncState = {};
    extParams = {};
    electionId = {};
    electionMetric = {};
    channelSequence = {};
    masterChannel = {};
    secondaryMasterChannel = {};
    rssiThresholds = {};
    presenceMode = {};
    electionParams = {};
    afTxMode = {};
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
    while (txUsed > 0) {
        mbuf_t m = txRing[txHead].packet;
        txRing[txHead].packet = nullptr;
        txRing[txHead].length = 0;
        txHead = (txHead + 1) % kTxRingCapacity;
        --txUsed;
        if (m)
            mbuf_freem(m);
    }
}

void AirportItlwmIwmAWDLInterface::stop(IOService *provider)
{
    stopping = true;
    itlAWDLSyncOn = 0;
    itlAWDLUmiPending = 0;
    if (timer) {
        timer->cancelTimeout();
        if (radio && radio->getMainWorkLoop())
            radio->getMainWorkLoop()->removeEventSource(timer);
        OSSafeReleaseNULL(timer);
    }
    drainTxQueue();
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

SInt32 AirportItlwmIwmAWDLInterface::setInterfaceEnable(bool enable)
{
    if (stopping)
        return kIOReturnNotReady;
    interfaceEnabled = enable;
    if (!enable) {
        syncEnabled = false;
        itlAWDLSyncOn = 0;
        updateLinkState(false);
        drainTxQueue();
    } else if (radio && radio->com.sc_awdl.enabled) {
        memcpy(radio->com.sc_awdl.awdl_addr, address.octet, 6);
        radio->com.sc_awdl.addr_known = true;
        updateLinkState(true);
    }
    XYLog("[iwm-awdl] setInterfaceEnable(%d) sync=%d\n", enable ? 1 : 0, syncEnabled ? 1 : 0);
    return kIOReturnSuccess;
}

void AirportItlwmIwmAWDLInterface::noteCountryCode(const char *cc)
{
    if (!cc || !cc[0] || !radio)
        return;
    const uint8_t preferred = ItlIwmAC8260::selectAwdlChannel(radio->com.sc_awdl.req_channel, cc);
    if (preferred && preferred != fixedChannel) {
        fixedChannel = preferred;
        gIwmAwdlFixedChannel = preferred;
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
        if (!linkUp)
            updateLinkState(true);
        else
            syncNativeReady(true);
    }
    if ((radio->com.sc_awdl.tick_count % 40U) == 0U && interfaceEnabled) {
        setProperty("IwmAWDLChannel", fixedChannel, 32);
        setProperty("IwmAWDLActionRx", actionDelivered, 32);
        setProperty("IwmAWDLDataRx", rxDataDelivered, 32);
        setProperty("IwmAWDLTxBuilt", txBuiltCount, 32);
        setProperty("IwmAWDLSyncMI", syncMIBuilt, 32);
        setProperty("IwmAWDLSyncPSF", syncPSFBuilt, 32);
    }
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

void AirportItlwmIwmAWDLInterface::notifyNativeDataPeer(const uint8_t *peerMac, bool transmit,
                                                        size_t ethBytes, uint64_t nowUS)
{
    if (!peerMac || !iwmBridgeValidUnicast(peerMac))
        return;
    auto *manager = AirportAWDLGetNativePeerManager(this);
    if (!manager || !manager->metaCast("IO80211AWDLPeerManager"))
        return;
    AirportAWDLNativeDataCountersDelta delta = {};
    if (transmit) {
        delta.txPackets = 1;
        delta.txBytes = ethBytes;
        AirportAWDLSetNativeTxActivity(manager, nowUS);
    } else {
        delta.rxPackets = 1;
        delta.rxBytes = ethBytes;
        AirportAWDLSetNativeRxActivity(manager, nowUS);
    }
    AirportAWDLUpdateNativeDataCounters(manager, &delta);
    if (nowUS < lastPeerNotifyUS || nowUS - lastPeerNotifyUS >= 50000ULL) {
        if (AirportAWDLLockNativePeers(manager)) {
            uint8_t key[6];
            memcpy(key, peerMac, 6);
            if (OSObject *peer = AirportAWDLFindNativePeer(manager, key))
                AirportAWDLNativePeerReceivedData(peer);
            AirportAWDLUnlockNativePeers(manager);
            lastPeerNotifyUS = nowUS;
        }
    }
}

IOReturn AirportItlwmIwmAWDLInterface::receiveActionFrame(mbuf_t packet, size_t frameLength,
                                                          uint32_t channel, int32_t rssi)
{
    if (!packet)
        return kIOReturnBadArgument;
    if (stopping || !bsd || !bsd->getIfnet() || frameLength < 40) {
        mbuf_freem(packet);
        ++actionDropped;
        return kIOReturnNotReady;
    }
    const auto *frame = static_cast<const uint8_t *>(mbuf_data(packet));
    const uint64_t receivedUS = iwmBridgeNowUS();
    AirportAWDL::NativeActionMetadata metadata;
    const uint32_t band = channel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
    if (!metadata.fill(frame, frameLength, uint16_t(channel), int16_t(rssi), band, receivedUS)) {
        mbuf_freem(packet);
        ++actionDropped;
        return kIOReturnBadArgument;
    }
    auto *pool = getMgmtFramePool();
    auto *buffer = pool ? pool->getBuffer() : nullptr;
    if (!buffer) {
        mbuf_freem(packet);
        ++actionDropped;
        return kIOReturnNoMemory;
    }
    void *bytes = buffer->getBytesNoCopy();
    const size_t hdrLen = (frame[1] & 0x80) ? 28 : 24;
    if (!bytes || frameLength <= hdrLen || frameLength - hdrLen > buffer->getCapacity()) {
        buffer->returnBuffer();
        mbuf_freem(packet);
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
    mbuf_freem(packet);
    ++actionDelivered;
    retain();
    bpfTapInput(buffer, 12, &metadata, sizeof(metadata));
    release();
    return kIOReturnSuccess;
}

void AirportItlwmIwmAWDLInterface::observeDataFrame(const uint8_t *frame, size_t length)
{
    if (stopping || !bsd || !bsd->getIfnet() || !frame || length < 24 + 8) {
        ++rxDataDropped;
        return;
    }
    const uint8_t fc0 = frame[0];
    const uint8_t fc1 = frame[1];
    if ((fc0 & 0x0c) != 0x08 || (fc1 & 0x03) != 0x00)
        return;
    size_t hdrLen = 24;
    if (fc0 & 0x80)
        hdrLen += 2;
    if (fc1 & 0x80)
        hdrLen += 4;
    if (length <= hdrLen + 16) {
        ++rxDataDropped;
        return;
    }
    const uint8_t *dst = frame + 4;
    const uint8_t *src = frame + 10;
    const uint8_t *body = frame + hdrLen;
    const size_t bodyLen = length - hdrLen;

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
               body[3] == 0x00 && body[4] == 0x00 && body[5] == 0x00) {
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

    if (bsd->inputPacket(pkt, uint32_t(ethLen))) {
        ++rxDataDelivered;
        if (!(dst[0] & 1))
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

    uint8_t syncBytes[27];
    iwmBridgeEncodeScheduleTLV4(
        syncBytes,
        uint8_t(fixedChannel ? fixedChannel : 149U),
        uint8_t(channelClass),
        uint16_t(syncParams.availability_window_period),
        uint16_t(syncParams.synchronization_frame_period),
        address.octet,
        16U,
        uint16_t(syncParams.availability_window_length));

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
    req.staticTLVs = tlvs;
    req.staticLength = tlvsLen;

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
            if (total < 14 || total > 1514) {
                mbuf_freem(pkt);
                ++txDroppedCount;
            } else {
                txRing[txTail].packet = pkt;
                txRing[txTail].length = uint16_t(total);
                txTail = (txTail + 1) % kTxRingCapacity;
                ++txUsed;
                ++txQueuedCount;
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

    mbuf_t ethPkt = txRing[txHead].packet;
    const size_t ethLen = txRing[txHead].length;
    txRing[txHead].packet = nullptr;
    txRing[txHead].length = 0;
    txHead = (txHead + 1) % kTxRingCapacity;
    --txUsed;

    if (!ethPkt || ethLen < 14 || ethLen > 1514) {
        if (ethPkt)
            mbuf_freem(ethPkt);
        ++txDroppedCount;
        return kIOReturnBadArgument;
    }

    uint8_t ethBuf[1520];
    if (mbuf_copydata(ethPkt, 0, ethLen, ethBuf) != 0) {
        mbuf_freem(ethPkt);
        ++txDroppedCount;
        return kIOReturnError;
    }
    mbuf_freem(ethPkt);

    const uint8_t *dst = ethBuf;
    const uint8_t *src = ethBuf + 6;
    const uint16_t etherType = iwmBridgeBE16(ethBuf + 12);
    const uint8_t *l3 = ethBuf + 14;
    const size_t l3Len = ethLen - 14;

    uint8_t outFrame[1600];
    memset(outFrame, 0, 26);
    outFrame[0] = 0x88; // QoS Data
    outFrame[1] = 0x00;
    memcpy(outFrame + 4, dst, 6);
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

    const size_t totalLen = 26 + bodyLen;
    mbuf_t outMbuf = iwmBridgeAllocMbuf(totalLen);
    if (!outMbuf) {
        ++txDroppedCount;
        return kIOReturnNoMemory;
    }
    memcpy(mbuf_data(outMbuf), outFrame, totalLen);
    ++txBuiltCount;
    if (!(dst[0] & 1))
        notifyNativeDataPeer(dst, true, ethLen, iwmBridgeNowUS());
    *packet = outMbuf;
    return kIOReturnSuccess;
}

// ---------------------------------------------------------------------------
// IO80211AWDLProtocol IOCTLs
// ---------------------------------------------------------------------------
IOReturn AirportItlwmIwmAWDLInterface::getSSID(apple80211_ssid_data *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setSSID(apple80211_ssid_data *d)
{
    return (d && d->ssid_len) ? kIOReturnUnsupported : kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getCHANNEL(apple80211_channel_data *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {};
    d->version = d->channel.version = APPLE80211_VERSION;
    d->channel.channel = fixedChannel ? fixedChannel : 149U;
    d->channel.flags = d->channel.channel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setCHANNEL(apple80211_channel_data *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getBSSID(apple80211_bssid_data *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION;
    memcpy(d->bssid.octet, ItlIwmAC8260::kAwdlBssid, 6);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_BSSID(apple80211_awdl_bssid *d)
{
    return (d && memcmp(d->bssid, ItlIwmAC8260::kAwdlBssid, 6) == 0) ?
        kIOReturnSuccess : kIOReturnUnsupported;
}

IOReturn AirportItlwmIwmAWDLInterface::getSTATE(apple80211_state_data *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION;
    d->state = (interfaceEnabled && linkUp) ? IEEE80211_S_RUN : IEEE80211_S_INIT;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = syncParams; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d)
{
    if (!d) return kIOReturnBadArgument;
    syncParams = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION;
    d->enabled = (interfaceEnabled && syncEnabled) ? 1 : 0;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d)
{
    if (!d) return kIOReturnBadArgument;
    syncEnabled = (d->enabled != 0);
    itlAWDLSyncOn = (interfaceEnabled && syncEnabled) ? 1U : 0U;
    if (syncEnabled && interfaceEnabled)
        updateLinkState(true);
    else if (!syncEnabled)
        syncNativeReady(false);
    XYLog("[iwm-awdl] setAWDL_SYNC_ENABLED=%u active=%u ch=%u\n",
          d->enabled, itlAWDLSyncOn, fixedChannel);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(
    apple80211_awdl_extension_state_machine_parameter *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = extParams; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(
    apple80211_awdl_extension_state_machine_parameter *d)
{
    if (!d) return kIOReturnBadArgument;
    extParams = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_ID(apple80211_awdl_election_id *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = electionId; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_ID(apple80211_awdl_election_id *d)
{
    if (!d) return kIOReturnBadArgument;
    electionId = *d;
    itlAWDLSelfElectionId = d->election_id;
    itlAWDLSelfElectionIdKnown = 1;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = electionMetric; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d)
{
    if (!d) return kIOReturnBadArgument;
    electionMetric = *d;
    itlAWDLSelfMetric = d->metric;
    itlAWDLSelfKnown = 1;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(
    apple80211_awdl_sync_channel_sequence *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = channelSequence; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(
    apple80211_awdl_sync_channel_sequence *d)
{
    if (!d) return kIOReturnBadArgument;
    channelSequence = *d;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION; d->max_peers = 32; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = masterChannel; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d)
{
    if (!d) return kIOReturnBadArgument;
    masterChannel = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SECONDARY_MASTER_CHANNEL(
    apple80211_awdl_secondary_master_channel *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = secondaryMasterChannel; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SECONDARY_MASTER_CHANNEL(
    apple80211_awdl_secondary_master_channel *d)
{
    if (!d) return kIOReturnBadArgument;
    secondaryMasterChannel = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_SYNC_STATE(apple80211_awdl_sync_state *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = syncState; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_STATE(apple80211_awdl_sync_state *d)
{
    if (!d) return kIOReturnBadArgument;
    syncState = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_RSSI_THRESHOLDS(
    apple80211_awdl_election_rssi_thresholds *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = rssiThresholds; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_RSSI_THRESHOLDS(
    apple80211_awdl_election_rssi_thresholds *d)
{
    if (!d) return kIOReturnBadArgument;
    rssiThresholds = *d;
    itlAWDLElectionRssiFromMacOS = d->range_close;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = presenceMode; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d)
{
    if (!d) return kIOReturnBadArgument;
    presenceMode = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = electionParams; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d)
{
    if (!d) return kIOReturnBadArgument;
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

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = afTxMode; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d)
{
    if (!d) return kIOReturnBadArgument;
    afTxMode = *d; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_MIN_RATE(apple80211_awdl_min_rate *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION; d->min_rate = minRateMbps; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_MIN_RATE(apple80211_awdl_min_rate *d)
{
    if (!d) return kIOReturnBadArgument;
    if (d->min_rate)
        minRateMbps = d->min_rate;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_ENCRYPTION_KEYS(apple80211_key *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *d)
{
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *d)
{
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_DEV_STATS(apple80211_awdl_dev_stats *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_CCA(apple80211_awdl_cca *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *d)
{
    if (!d) return kIOReturnBadArgument;
    *d = {}; d->version = APPLE80211_VERSION; d->length = sizeof(*d); return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::getLLW_PARAMS(apple80211_llw_params *)
{
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmIwmAWDLInterface::setLLW_PARAMS(apple80211_llw_params *)
{
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmIwmAWDLInterface::setPEER_CACHE_CONTROL(apple80211_peer_cache_control *d)
{
    if (stopping || !d)
        return kIOReturnNotReady;
    if (!iwmBridgeValidUnicast(d->address))
        return kIOReturnBadArgument;
    apple80211_peer_cache_control reply = *d;
    reply.version = APPLE80211_VERSION;
    if (d->operation == 0 || d->operation == 6)
        reply.operation = 1; // added/updated indication
    else if (d->operation == 2)
        reply.operation = 3; // deleted indication
    else
        return kIOReturnSuccess;
    if (auto *ctrl = getController())
        ctrl->postMessage(this, APPLE80211_M_PEER_CACHE_CONTROL, &reply, sizeof(reply), true);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *d)
{
    if (!d || d->payload_len > kMaxTemplateLen || (!d->payload && d->payload_len))
        return kIOReturnBadArgument;
    const auto *bytes = static_cast<const uint8_t *>(d->payload);
    size_t psfUsed = 0, miUsed = 0;
    for (size_t at = 0; at + 3 <= d->payload_len;) {
        const size_t tlvLen = iwmBridgeLE16(bytes + at + 1);
        const size_t total = 3 + tlvLen;
        if (at + total > d->payload_len)
            return kIOReturnBadArgument;
        const uint8_t type = bytes[at];
        if (type != 4 && miUsed + total <= kMaxTemplateLen) {
            memcpy(miTemplate + miUsed, bytes + at, total);
            miUsed += total;
        }
        if (type != 4 && type != 5 && type != 18 && type != 24 && type != 21 &&
            psfUsed + total <= kMaxTemplateLen) {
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

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *d)
{
    if (!d || !d->data || d->data_len == 0 || d->data_len > kMaxTemplateLen)
        return kIOReturnSuccess;
    if (d->destination[0] & 1)
        return kIOReturnSuccess;
    // Strip any embedded TLV 4 (sync params) because buildLocalFrame injects TLV 4 once.
    size_t used = 0;
    for (size_t at = 0; at + 3 <= d->data_len;) {
        const size_t tlvLen = iwmBridgeLE16(d->data + at + 1);
        const size_t total = 3 + tlvLen;
        if (at + total > d->data_len)
            break;
        if (d->data[at] != 4 && used + total <= kMaxTemplateLen) {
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

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_PEER_TRAFFIC_REGISTRATION(
    apple80211_awdl_peer_traffic_registration *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setCOMPANION_SKYWALK_IF_CREATE(
    apple80211_companion_skywalk_if_create *)
{
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_OOB_SEC_PAYLOAD_REQUEST(
    apple80211_awdl_af_sec_payload_request *)
{
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmIwmAWDLInterface::setTX_RATE(apple80211_tx_rate *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setPSF_DWELL(apple80211_awdl_psf_dwell_params *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_CONFIG(apple80211_awdl_config_request *)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwmIwmAWDLInterface::setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *)
{
    return kIOReturnSuccess;
}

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

    iwmAWDLInterface = new AirportItlwmIwmAWDLInterface;
    if (!iwmAWDLInterface || !iwmAWDLInterface->init(this, &mac, APPLE80211_VIF_AWDL, "awdl"))
        goto fail;
    IOSkywalkEthernetInterface::RegistrationInfo info = {};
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
    if (awdlBSD)
        awdlBSD->registerService();
    XYLog("[iwm-awdl] attached awdl0 for ItlIwm (-iwmawdltest active)\n");
    return true;
fail:
    XYLog("[iwm-awdl] failed to attach awdl0 for ItlIwm\n");
    stopIwmAWDLInterface();
    return false;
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
