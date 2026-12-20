"""Regressions for v2.5.3 Track B:
1. AirportWCL::InfraRealtimeTracker tracks infra AC_VI + AC_VO packet rates (>= 10 pkts/1s,
   5.0 s hold grace) while ignoring BE/BK traffic and sparse < 10 pkt/s bursts.
2. WCL associated background scan protection suppresses non-directed strong-RSSI (>= -68 dBm)
   background scans (including splitContinuation=true multi-sweep bursts and setSCAN_CONTROL)
   during active infra realtime audio, while preserving directed SSID scans, weak-RSSI (< -68 dBm)
   roaming scans, and unassociated / OFF->ON reconnect scans.
3. AirportWCL::scanTiming clamps live associated fragmented scans to {maxOutTU=28, fragmented=true,
   suspendTU=120} during infra realtime traffic while preserving directed non-fragmented dwells
   and all legacy non-realtime timings.
4. Legacy AirportSTAIOCTL setSCAN_REQ / setSCAN_REQ_MULTIPLE apply the same strong-RSSI
   suppression and ScopedLiveBgscanInfraRealtime protection.
5. AirportItlwm::setLinkStatus mirrors kIOLinkStatus ("IOLinkStatus", 32-bit) onto bsdInterface
   (en1) and fNetIf without introducing recordOutputPacket/recordInputPacket regressions.
6. Freestanding x86_64 -mkernel -fapple-kext ABI emits zero __cxa_guard symbols.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

import test_regressions as support
from test_offline import definition


class WCLV253InfraRealtimeScanTests(unittest.TestCase):
    compile_run = support.Regressions.compile_run

    def test_v253_infra_realtime_tracker_and_scan_timing(self):
        src = r"""
#include <cassert>
#include <cstdint>
#define __MAC_15_2 150200
#define __IO80211_TARGET __MAC_15_2
#include "AirportItlwm/WCL/WCL.hpp"

struct MockIc {
    uint64_t ic_wcl_tx_packets[4] = {};
    uint64_t ic_wcl_rx_packets[4] = {};
};

struct MinimalIc {
    int ic_state = 0;
};

int main() {
    using namespace AirportWCL;

    // 1. SFINAE packet sampler reads ONLY AC_VI (2) + AC_VO (3), never AC_BE (0) / AC_BK (1).
    MockIc ic;
    ic.ic_wcl_tx_packets[0] = 50000;
    ic.ic_wcl_tx_packets[1] = 25000;
    ic.ic_wcl_rx_packets[0] = 80000;
    ic.ic_wcl_rx_packets[1] = 12000;
    assert(sampleInfraRealtimePackets(&ic) == 0);
    ic.ic_wcl_tx_packets[2] = 6;
    ic.ic_wcl_tx_packets[3] = 4;
    ic.ic_wcl_rx_packets[2] = 3;
    ic.ic_wcl_rx_packets[3] = 7;
    assert(sampleInfraRealtimePackets(&ic) == 20);
    MinimalIc minIc;
    assert(sampleInfraRealtimePackets(&minIc) == 0);

    // 2. InfraRealtimeTracker: BE/BK traffic (0 VI/VO pkts) never activates; sparse < 10 pkt/s never activates.
    InfraRealtimeTracker rt = {};
    uint64_t nowUS = 10000000ULL;
    assert(!rt.sample(0, nowUS));
    for (unsigned i = 1; i <= 10; ++i) {
        nowUS += 819000ULL; // ~819 ms beacon cadence
        assert(!rt.sample(uint64_t(i) * 5ULL, nowUS)); // ~6.1 pkt/s < 10 pkt/s
    }

    // 3. Paused HomePod mini PTP (~16 pkt/s across 819 ms intervals) activates & holds 5.0 s grace!
    uint64_t basePkts = 50;
    nowUS += 819000ULL;
    basePkts += 13; // 13 pkts in 819 ms -> >= 10 pkts within 1s window
    assert(rt.sample(basePkts, nowUS));
    assert(rt.isActive(nowUS));

    // Traffic stops: holds for 4.999 s, expires cleanly at 5.000 s.
    assert(rt.sample(basePkts, nowUS + 4999000ULL));
    assert(!rt.sample(basePkts, nowUS + 5000000ULL));
    assert(!rt.isActive(nowUS + 5000000ULL));

    // 4. Rate check spanning just over 1s window (e.g., 12 pkt/s sampled at 819 ms then 1638 ms):
    rt.reset();
    nowUS = 30000000ULL;
    assert(!rt.sample(100, nowUS));
    assert(!rt.sample(109, nowUS + 819000ULL));        // 9 pkts in 819 ms -> window kept open
    assert(rt.sample(119, nowUS + 1638000ULL));        // 19 pkts in 1.638 s = 11.6 pkt/s >= 10 pkt/s!

    // 5. Counter reset / backward wrap safety & huge count overflow safety under UBSan:
    assert(rt.sample(5, nowUS + 2000000ULL));          // wrap resets baseline while honoring existing hold
    assert(rt.sample(UINT64_MAX - 10ULL, nowUS + 2500000ULL));

    // 6. shouldThrottleAssociatedBgscan: suppresses splitContinuation=true and lastScan=0 when
    //    infraRealtimeActive && rssi >= -68 && !directedSSID, while preserving directed & weak RSSI!
    assert(shouldThrottleAssociatedBgscan(0, 50000000ULL, -44, 45000000ULL, -68, false, false, true));
    assert(shouldThrottleAssociatedBgscan(0, 50000000ULL, -68, 45000000ULL, -68, false, true, true));
    assert(!shouldThrottleAssociatedBgscan(0, 50000000ULL, -69, 45000000ULL, -68, false, false, true));
    assert(!shouldThrottleAssociatedBgscan(0, 50000000ULL, -44, 45000000ULL, -68, true, false, true));
    assert(!shouldThrottleAssociatedBgscan(0, 50000000ULL, -44, 45000000ULL, -68, false, true, false));

    // 7. scanTiming: 4-arg and ScopedLiveBgscanInfraRealtime both enforce {28, true, 120} when
    //    associated && supportsFragmentation, preserve non-fragmented directed dwells {120, false, 120},
    //    and preserve unassociated {0, false, 0}.
    auto tRt = scanTiming(0, true, true, true);
    assert(tRt.maxOutTU == 28 && tRt.fragmented && tRt.suspendTU == 120);
    auto tRtAway = scanTiming(110, true, true, true);
    assert(tRtAway.maxOutTU == 28 && tRtAway.fragmented && tRtAway.suspendTU == 120);
    auto tRtNoFrag = scanTiming(0, true, false, true);
    assert(tRtNoFrag.maxOutTU == 120 && !tRtNoFrag.fragmented && tRtNoFrag.suspendTU == 120);
    auto tRtUnassoc = scanTiming(0, false, true, true);
    assert(tRtUnassoc.maxOutTU == 0 && !tRtUnassoc.fragmented && tRtUnassoc.suspendTU == 0);

    // Scoped guard affects 3-arg HAL calls and restores cleanly on scope exit:
    assert(!liveBgscanInfraRealtimeFlag());
    {
        ScopedLiveBgscanInfraRealtime guard(true);
        auto tScoped = scanTiming(0, true, true);
        assert(tScoped.maxOutTU == 28 && tScoped.fragmented && tScoped.suspendTU == 120);
        auto tScopedDir = scanTiming(0, true, false);
        assert(tScopedDir.maxOutTU == 120 && !tScopedDir.fragmented && tScopedDir.suspendTU == 120);
    }
    assert(!liveBgscanInfraRealtimeFlag());
    auto tLegacy = scanTiming(0, true, true);
    assert(tLegacy.maxOutTU == 120 && !tLegacy.fragmented && tLegacy.suspendTU == 120);
    return 0;
}
"""
        self.compile_run(src)

    def test_v253_wcl_bgscan_suppression_preserves_directed_weak_rssi_and_unassociated(self):
        wcl_methods = "\n\n".join(
            definition("AirportItlwm/WCL/WCL.cpp", "AirportItlwmSkywalkInterface::" + name)
            for name in (
                "beginWCLScan",
                "completeWCLScanFromCache",
                "startWCLScan",
                "finishWCLScan",
                "completeWCLScan",
                "leaveWCLNetwork",
                "handleWCLLink",
                "setSCAN_CONTROL",
                "stopWCLGated",
            )
        )

        src = (
            r"""
#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>

#define KERNEL 1
#define AIRPORT_WCL 1
#define __MAC_15_2 150200
#define __IO80211_TARGET __MAC_15_2
#include "AirportItlwm/WCL/WCL.hpp"

using IOReturn = int;
using OSObject = struct OSObjectStub;

enum {
    kIOReturnSuccess = 0,
    kIOReturnBadArgument = 1,
    kIOReturnBusy = 2,
    kIOReturnNotReady = 3,
    kIOReturnAborted = 4,
    kIOReturnOffline = 5,
    kIOReturnUnsupported = 6,
    kIOReturnError = 7,
    kIOReturnTimeout = 8
};
enum {
    IFF_UP = 1,
    IFF_RUNNING = 2,
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
    IEEE80211_F_BGSCAN = 1 << 0,
    IEEE80211_F_ASCAN = 1 << 1,
    IEEE80211_F_PSK = 1 << 2,
    IEEE80211_F_DESBSSID = 1 << 3,
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    IWM_MIN_DBM = -100
};

static uint64_t fakeClockUS = 10000000ULL;
static uint64_t mach_absolute_time() { return fakeClockUS * 1000ULL; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t; }
static bool IEEE80211_ADDR_EQ(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }
static void explicit_bzero(void *p, size_t n) { memset(p, 0, n); }

struct ieee80211_channel { uint32_t ic_flags = 0; };
struct ieee80211_node {
    uint8_t ni_bssid[6] = {};
    uint8_t ni_essid[32] = {};
    uint8_t ni_esslen = 0;
    int32_t ni_rssi = 56; // -100 + 56 = -44 dBm (strong)
    uint8_t *ni_rsnie_tlv = nullptr;
    size_t ni_rsnie_tlv_len = 0;
};
struct ieee80211_tree { std::vector<ieee80211_node *> nodes; };
#define RB_FOREACH(var, name, head) for (auto *var : (head)->nodes)

struct ieee80211com {
    struct {
        unsigned if_flags = IFF_UP | IFF_RUNNING;
        uint64_t if_ibytes = 0;
        uint64_t if_obytes = 0;
    } ic_if;
    int ic_state = IEEE80211_S_RUN;
    unsigned ic_flags = 0;
    ieee80211_node *ic_bss = nullptr;
    ieee80211_tree ic_tree;
    ieee80211_channel ic_channels[256] = {};
    uint8_t ic_chan_active[32] = {};
    bool ic_wcl_mac_reconfig = false;
    bool ic_wcl_join_requested = false;
    unsigned ic_wcl_join_channel = 0;
    bool ic_wcl_scan_requested = false;
    bool ic_wcl_scan_active = false;
    uint32_t ic_wcl_scan_ssid_length = 0;
    uint8_t ic_wcl_scan_ssid[32] = {};
    uint32_t ic_wcl_scan_ssid_count = 0;
    uint8_t ic_wcl_scan_ssid_lengths[10] = {};
    uint8_t ic_wcl_scan_ssids[10][32] = {};
    bool ic_wcl_scan_restricted = false;
    uint8_t ic_wcl_scan_channels[32] = {};
    bool ic_wcl_enterprise = false;
    uint8_t ic_psk[32] = {};
    uint8_t ic_des_essid[32] = {};
    uint8_t ic_des_esslen = 0;
    uint16_t ic_deauth_reason = 0;
    uint64_t ic_wcl_tx_packets[4] = {};
    uint64_t ic_wcl_rx_packets[4] = {};
    unsigned unassocScanStarts = 0;
    int (*ic_newstate)(ieee80211com *, int, int) = nullptr;
};

static int mockNewstate(ieee80211com *ic, int st, int) {
    ic->ic_state = st;
    if (st == IEEE80211_S_SCAN)
        ++ic->unassocScanStarts;
    return 0;
}

static unsigned liveBgscanStarts = 0;
static AirportWCL::ScanTiming lastObservedBgscanTiming = {};
static void ieee80211_begin_cache_bgscan(decltype(ieee80211com::ic_if) *ifp) {
    auto *ic = reinterpret_cast<ieee80211com *>(ifp);
    const bool directed = ic->ic_wcl_scan_active && ic->ic_wcl_scan_ssid_length != 0;
    // Mirrors exact 3-arg call in ItlIwx.cpp (iwx_umac_scan_v12 / v14):
    lastObservedBgscanTiming = AirportWCL::scanTiming(0, true, !directed);
    ic->ic_flags |= IEEE80211_F_BGSCAN;
    ++liveBgscanStarts;
}
static void ieee80211_new_state(ieee80211com *ic, int st, int arg) {
    if (ic->ic_newstate) ic->ic_newstate(ic, st, arg);
}
static void ieee80211_disable_rsn(ieee80211com *) {}
static void ieee80211_disable_wep(ieee80211com *) {}

struct DriverControllerStub {
    unsigned abortCalls = 0;
    unsigned clearCalls = 0;
    void abortScanning() { ++abortCalls; }
    void clearScanningFlags() { ++clearCalls; }
};
struct HalStub {
    ieee80211com ic;
    ieee80211_node bss;
    DriverControllerStub drv;
    HalStub() {
        ic.ic_newstate = mockNewstate;
        const uint8_t ap[6] = {0x02, 0x00, 0x00, 0x00, 0x48, 0x01};
        memcpy(bss.ni_bssid, ap, 6);
        bss.ni_esslen = 8;
        memcpy(bss.ni_essid, "InfraLab", 8);
        ic.ic_bss = &bss;
        for (unsigned c : {1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,
                           36U,40U,44U,48U,52U,56U,60U,64U,
                           100U,104U,108U,112U,116U,120U,
                           124U,128U,132U,136U,140U,144U,
                           149U,153U,157U,161U,165U}) {
            ic.ic_channels[c].ic_flags = 1;
            ic.ic_chan_active[c / 8] |= 1U << (c % 8);
        }
    }
    ieee80211com *get80211Controller() { return &ic; }
    DriverControllerStub *getDriverController() { return &drv; }
};
struct WorkLoopStub { bool inGate() const { return true; } };
struct CommandGateStub {
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       void *a0, void *a1 = nullptr, void *a2 = nullptr, void *a3 = nullptr) {
        return fn(nullptr, a0, a1, a2, a3);
    }
};
struct AWDLStub {
    bool media = false;
    bool continuityMediaActive() const { return media; }
};
struct InstanceStub {
    WorkLoopStub wl;
    AWDLStub awdl;
    AWDLStub *awdlInterface = &awdl;
    unsigned scanResults = 0;
    std::vector<int> scanDoneStatuses;
    WorkLoopStub *getWorkLoop() { return &wl; }
    void postMessage(void *, unsigned code, const void *data, size_t, bool) {
        if (code == AirportWCL::ScanResult)
            ++scanResults;
        else if (code == AirportWCL::ScanDone)
            scanDoneStatuses.push_back(*static_cast<const int *>(data));
    }
};
struct IOTimerEventSource {
    int delay = -1;
    void setTimeoutMS(int ms) { delay = ms; }
    void cancelTimeout() { delay = -1; }
};
struct apple80211ScanRequest { uint8_t bytes[0x1550] = {}; };
struct apple80211_scan_control_params { uint8_t bytes[5] = {}; };

struct AirportItlwmSkywalkInterface {
    HalStub hal;
    HalStub *fHalService = &hal;
    CommandGateStub gate;
    CommandGateStub *_fCommandGate = &gate;
    IOTimerEventSource scanTimer, joinTmr;
    IOTimerEventSource *scanSource = &scanTimer;
    IOTimerEventSource *joinTimer = &joinTmr;
    InstanceStub owner;
    InstanceStub *instance = &owner;
    uint8_t joinBSSID[6] = {0x02, 0x00, 0x00, 0x00, 0x48, 0x01};
    bool scanPending = false, scanCompleted = false, scanSkipCompletion = false, scanDeferred = false;
    AirportWCL::ScanRequest wclScanRequest = {};
    bool wclBssValid = true, wclLinkIndicated = false;
    uint8_t wclBssInfo[sizeof(AirportWCL::BeaconMetadata) + 0x800] = {};
    bool joinPending = false, joinDeferred = false;
    AirportWCL::JoinRequest deferredJoin = {};
    bool assocNotified = true, firstBeaconNotified = true, portAuthorized = true;
    bool wclRoamLock = false, wclRealTimeMode = false;
    uint64_t wclLastReportedRateBps = 0;
    uint64_t wclLastLiveBgscanUS = 0;
    uint32_t wclAssociatedBeacons = 1;
    bool wclStopping = false;
    uint64_t wclCountryGeneration = 0;
    bool disassocIsVoluntary = false;

    void clearWCLPMKSA() {}
    void updateWCLLinkQuality(bool = false) {}
    void syncInfraDataBandwidths() {}
    void finishWCLJoin(uint16_t, uint16_t, IOReturn) {}
    void publishWCLBeacon(const ieee80211_node *, const uint8_t *, size_t, bool = false) {}

    IOReturn beginWCLScan(apple80211ScanRequest *);
    bool completeWCLScanFromCache(const AirportWCL::ScanRequest &);
    IOReturn startWCLScan(const AirportWCL::ScanRequest &);
    void finishWCLScan(IOReturn);
    void completeWCLScan();
    IOReturn leaveWCLNetwork();
    void handleWCLLink(bool);
    IOReturn setSCAN_CONTROL(apple80211_scan_control_params *);
    static IOReturn stopWCLGated(OSObject *, void *, void *, void *, void *);
};

static void putU32(uint8_t *p, uint32_t v) {
    p[0] = uint8_t(v & 0xff);
    p[1] = uint8_t((v >> 8) & 0xff);
    p[2] = uint8_t((v >> 16) & 0xff);
    p[3] = uint8_t((v >> 24) & 0xff);
}

static apple80211ScanRequest makeScanReq(const std::vector<unsigned> &chans, uint32_t type = 1,
                                         const char *ssid = nullptr) {
    apple80211ScanRequest req = {};
    putU32(req.bytes + 0x40, type);
    putU32(req.bytes + 0x54, uint32_t(chans.size()));
    for (size_t i = 0; i < chans.size(); ++i) {
        uint8_t *e = req.bytes + 0x58 + i * 12;
        putU32(e + 0, 1);
        putU32(e + 4, chans[i]);
        putU32(e + 8, chans[i] <= 14 ? 0x8U : 0x10U);
    }
    if (ssid) {
        const uint32_t len = uint32_t(strlen(ssid));
        putU32(req.bytes + 0x1c, len);
        memcpy(req.bytes + 0x20, ssid, len);
    }
    return req;
}

"""
            + wcl_methods
            + r"""

int main() {
    AirportItlwmSkywalkInterface s;
    AirportWCL::BeaconMetadata meta = {};
    meta.channel = 48;
    meta.ssidLength = 8;
    memcpy(meta.ssid, "InfraLab", 8);
    memcpy(meta.bssid, s.joinBSSID, 6);
    memcpy(s.wclBssInfo, &meta, sizeof(meta));

    const std::vector<std::vector<unsigned>> sevenSweeps = {
        {1, 2, 3, 4, 5, 6},
        {7, 8, 9, 10, 11, 12},
        {36, 40, 44, 48, 52, 56},
        {60, 64, 100, 104, 108, 112},
        {116, 120, 124, 128, 132, 136},
        {140, 144, 149, 153, 157, 161},
        {165, 13}
    };

    // 1. Activate infra realtime via AC_VI / AC_VO (>= 10 pkts/s); BE/BK alone does NOT trigger.
    AirportWCL::splitScanBurstFor(&s).realtime.sample(0, fakeClockUS);
    fakeClockUS += 800000ULL;
    s.hal.ic.ic_wcl_tx_packets[0] += 5000;
    s.hal.ic.ic_wcl_rx_packets[1] += 5000;
    // Still not active -> sweep 1 runs live on hardware!
    auto sweep0 = makeScanReq(sevenSweeps[0], 1);
    assert(s.beginWCLScan(&sweep0) == kIOReturnSuccess);
    assert(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN);
    assert(liveBgscanStarts == 1);
    assert(!lastObservedBgscanTiming.fragmented && lastObservedBgscanTiming.maxOutTU == 120);
    s.hal.ic.ic_flags &= ~IEEE80211_F_BGSCAN;
    s.scanCompleted = true;
    s.completeWCLScan();

    // 2. Now HomePod mini AirPlay / PTP begins mid-burst (16 VI/VO pkts in 500 ms)!
    //    Sweeps 2..7 arrive 20 ms apart with splitContinuation == true, yet ALL 6 MUST be suppressed!
    fakeClockUS += 500000ULL;
    s.hal.ic.ic_wcl_tx_packets[2] += 12;
    s.hal.ic.ic_wcl_rx_packets[3] += 4;
    for (size_t i = 1; i < sevenSweeps.size(); ++i) {
        fakeClockUS += 20000ULL;
        auto req = makeScanReq(sevenSweeps[i], i >= 2 ? 2U : 1U);
        assert(s.beginWCLScan(&req) == kIOReturnSuccess);
        assert(!(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
        assert(s.scanPending && s.scanCompleted && s.scanTimer.delay == 1);
        s.completeWCLScan();
        assert(s.owner.scanDoneStatuses.back() == kIOReturnSuccess);
    }
    assert(liveBgscanStarts == 1); // Zero extra live sweeps during AirPlay!

    // 3. Even 60 s later (past 45 s cooldown), with continued VI/VO traffic, a fresh 7-sweep burst
    //    at RSSI = -44 dBm is 100% suppressed from cache!
    fakeClockUS += 60000000ULL;
    AirportWCL::splitScanBurstFor(&s).realtime.sample(
        AirportWCL::sampleInfraRealtimePackets(&s.hal.ic), fakeClockUS);
    fakeClockUS += 500000ULL;
    s.hal.ic.ic_wcl_tx_packets[2] += 80;
    s.hal.ic.ic_wcl_rx_packets[2] += 20;
    const unsigned resultsBefore = s.owner.scanResults;
    for (size_t i = 0; i < sevenSweeps.size(); ++i) {
        fakeClockUS += 15000ULL;
        auto req = makeScanReq(sevenSweeps[i], i >= 2 ? 2U : 1U);
        assert(s.beginWCLScan(&req) == kIOReturnSuccess);
        assert(!(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
        assert(s.scanCompleted && s.scanTimer.delay == 1);
        s.completeWCLScan();
    }
    assert(liveBgscanStarts == 1);
    assert(s.owner.scanResults > resultsBefore); // Cached associated BSS was served!

    // 4. Directed single-SSID hidden scan STILL runs live with contiguous 120 TU dwell!
    fakeClockUS += 100000ULL;
    auto hiddenReq = makeScanReq(sevenSweeps[2], 2, "HiddenTarget5G");
    assert(s.beginWCLScan(&hiddenReq) == kIOReturnSuccess);
    assert(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN);
    assert(liveBgscanStarts == 2);
    assert(!lastObservedBgscanTiming.fragmented && lastObservedBgscanTiming.maxOutTU == 120);
    assert(!AirportWCL::liveBgscanInfraRealtimeFlag());
    // setSCAN_CONTROL MUST NOT cancel a directed scan!
    apple80211_scan_control_params ctrl = {};
    assert(s.setSCAN_CONTROL(&ctrl) == kIOReturnSuccess);
    assert(s.scanPending && (s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
    s.hal.ic.ic_flags &= ~IEEE80211_F_BGSCAN;
    s.scanCompleted = true;
    s.completeWCLScan();

    // 5. Weak RSSI (-72 dBm < -68 dBm) roaming scan STILL runs live AND receives fragmented
    //    low-latency timing {maxOutTU=28, fragmented=true, suspendTU=120} via ScopedLiveBgscanInfraRealtime!
    fakeClockUS += 100000ULL;
    s.hal.bss.ni_rssi = 28; // -100 + 28 = -72 dBm
    auto roamReq = makeScanReq(sevenSweeps[2], 1);
    assert(s.beginWCLScan(&roamReq) == kIOReturnSuccess);
    assert(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN);
    assert(liveBgscanStarts == 3);
    assert(lastObservedBgscanTiming.maxOutTU == 28 &&
           lastObservedBgscanTiming.fragmented &&
           lastObservedBgscanTiming.suspendTU == 120);
    assert(!AirportWCL::liveBgscanInfraRealtimeFlag());
    // setSCAN_CONTROL MUST NOT cancel weak-RSSI roaming scan!
    assert(s.setSCAN_CONTROL(&ctrl) == kIOReturnSuccess);
    assert(s.scanPending && (s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
    // Once RSSI recovers to -44 dBm during AirPlay, setSCAN_CONTROL suppresses non-directed bgscan:
    s.hal.bss.ni_rssi = 56;
    assert(s.setSCAN_CONTROL(&ctrl) == kIOReturnSuccess);
    assert(!s.scanPending && !(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
    assert(s.hal.drv.abortCalls == 1 && s.hal.drv.clearCalls == 0);
    assert(s.owner.scanDoneStatuses.back() == kIOReturnSuccess);

    // A repeated link indication must not extend the DHCP window indefinitely.
    s.handleWCLLink(false);
    s.handleWCLLink(true);
    auto &rt = AirportWCL::splitScanBurstFor(&s).realtime;
    assert(rt.isActive(fakeClockUS));
    fakeClockUS += 1000000ULL;
    s.handleWCLLink(true);
    auto initial = makeScanReq(sevenSweeps[0], 1);
    assert(s.beginWCLScan(&initial) == kIOReturnSuccess);
    assert(liveBgscanStarts == 3 && !(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
    s.completeWCLScan();
    fakeClockUS += 7000000ULL;
    assert(!rt.isActive(fakeClockUS));

    // Native infrastructure priority covers AirPlay setup with no VI/VO delta.
    rt.noteNativePriority(fakeClockUS, true);
    assert(s.beginWCLScan(&initial) == kIOReturnSuccess);
    assert(liveBgscanStarts == 3 && !(s.hal.ic.ic_flags & IEEE80211_F_BGSCAN));
    s.completeWCLScan();
    assert(rt.isActive(fakeClockUS + 499999));
    assert(!rt.isActive(fakeClockUS + 500000));
    rt.noteNativePriority(fakeClockUS, false);
    assert(!rt.isActive(fakeClockUS));
    assert(s.beginWCLScan(&initial) == kIOReturnSuccess);
    assert(liveBgscanStarts == 4);
    s.hal.ic.ic_flags &= ~IEEE80211_F_BGSCAN;
    s.scanCompleted = true;
    s.completeWCLScan();
    rt.noteNativePriority(fakeClockUS, true);
    rt.noteLinkUp(fakeClockUS);

    // 6. Leave / disconnect resets InfraRealtimeTracker and unassociated scans run live immediately!
    assert(s.leaveWCLNetwork() == kIOReturnSuccess);
    assert(!AirportWCL::splitScanBurstFor(&s).realtime.isActive(fakeClockUS));
    assert(s.hal.ic.ic_state == IEEE80211_S_INIT);
    const unsigned unassocBefore = s.hal.ic.unassocScanStarts;
    auto reconnReq = makeScanReq(sevenSweeps[2], 1);
    assert(s.beginWCLScan(&reconnReq) == kIOReturnSuccess);
    assert(s.hal.ic.ic_state == IEEE80211_S_SCAN);
    assert(s.hal.ic.unassocScanStarts == unassocBefore + 1);
    s.scanCompleted = true;
    s.completeWCLScan();

    // Cleanup slot cleanly:
    assert(AirportItlwmSkywalkInterface::stopWCLGated(nullptr, &s, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    return 0;
}
"""
        )
        self.compile_run(src)

    def test_v253_sta_ioctl_scan_req_and_multiple_realtime_protection(self):
        scan_req = definition("AirportItlwm/AirportSTAIOCTL.cpp", "AirportItlwm::setSCAN_REQ")
        scan_multi = definition("AirportItlwm/AirportSTAIOCTL.cpp", "AirportItlwm::setSCAN_REQ_MULTIPLE")

        src = (
            r"""
#include <cassert>
#include <cstdint>
#include <cstring>

#define KERNEL 1
#define IO80211FAMILY_V2 1
#define AIRPORT_WCL 1
#define __MAC_15_2 150200
#define __IO80211_TARGET __MAC_15_2
#include "AirportItlwm/WCL/WCL.hpp"

using IOReturn = int;
using OSObject = struct OSObjectStub;

enum {
    kIOReturnSuccess = 0,
    IEEE80211_S_INIT = 0,
    IEEE80211_S_RUN = 4,
    APPLE80211_SCAN_TYPE_ACTIVE = 1,
    APPLE80211_SCAN_TYPE_PASSIVE = 2,
    APPLE80211_SCAN_TYPE_FAST = 3,
    IWM_MIN_DBM = -100
};

static uint64_t fakeClockUS = 20000000ULL;
static uint64_t mach_absolute_time() { return fakeClockUS * 1000ULL; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t; }

struct ieee80211_node { int32_t ni_rssi = 56; }; // -44 dBm
struct ieee80211com {
    struct { int ac_if = 0; } ic_ac;
    int ic_state = IEEE80211_S_RUN;
    ieee80211_node *ic_bss = nullptr;
    uint64_t ic_wcl_tx_packets[4] = {};
    uint64_t ic_wcl_rx_packets[4] = {};
};

static unsigned bgscanCalls = 0;
static AirportWCL::ScanTiming lastTiming = {};
static void ieee80211_begin_cache_bgscan(int *) {
    ++bgscanCalls;
    lastTiming = AirportWCL::scanTiming(0, true, true);
}

struct apple80211_scan_data {
    uint32_t scan_type = APPLE80211_SCAN_TYPE_ACTIVE;
    uint32_t ssid_len = 0;
    uint8_t ssid[32] = {};
};
struct apple80211_ssid_data {
    uint32_t ssid_len = 0;
    uint8_t ssid_bytes[32] = {};
};
struct apple80211_scan_multiple_data {
    uint32_t ssid_count = 0;
    apple80211_ssid_data ssids[10] = {};
};
struct TimerStub {
    int delay = -1;
    unsigned enables = 0;
    void setTimeoutMS(int ms) { delay = ms; }
    void enable() { ++enables; }
};
struct WorkLoopStub { bool inGate() const { return true; } };
struct CommandGateStub {
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       void *a0, void *a1, void *a2, void *a3 = nullptr) {
        return fn(nullptr, a0, a1, a2, a3);
    }
};
static CommandGateStub gGate;
static CommandGateStub *_fCommandGate = &gGate;

struct AWDLStub {
    bool media = false;
    bool continuityMediaActive() const { return media; }
};
struct HalStub {
    ieee80211com ic;
    ieee80211_node bss;
    HalStub() { ic.ic_bss = &bss; }
    ieee80211com *get80211Controller() { return &ic; }
};

struct AirportItlwm {
    WorkLoopStub wl;
    HalStub hal;
    HalStub *fHalService = &hal;
    AWDLStub awdl;
    AWDLStub *awdlInterface = &awdl;
    TimerStub timer;
    TimerStub *scanSource = &timer;
    void *fNetIf = reinterpret_cast<void *>(0x1234);
    int scanCursor = 0;

    WorkLoopStub *getWorkLoop() { return &wl; }
    IOReturn setSCAN_REQ(OSObject *, struct apple80211_scan_data *);
    IOReturn setSCAN_REQ_MULTIPLE(OSObject *, struct apple80211_scan_multiple_data *);
};

"""
            + scan_req
            + "\n\n"
            + scan_multi
            + r"""

int main() {
    AirportItlwm drv;
    AirportWCL::resetSplitScanBurst(drv.fNetIf, true);

    // Warm tracker & trigger AC_VI/AC_VO >= 10 pkts/s:
    AirportWCL::splitScanBurstFor(drv.fNetIf).realtime.sample(0, fakeClockUS);
    fakeClockUS += 500000ULL;
    drv.hal.ic.ic_wcl_tx_packets[2] = 15;

    // 1. Non-directed strong-RSSI setSCAN_REQ & setSCAN_REQ_MULTIPLE are suppressed (10 ms cached):
    apple80211_scan_data sd = {};
    assert(drv.setSCAN_REQ(nullptr, &sd) == kIOReturnSuccess);
    assert(bgscanCalls == 0 && drv.timer.delay == 10);

    apple80211_scan_multiple_data sm = {};
    assert(drv.setSCAN_REQ_MULTIPLE(nullptr, &sm) == kIOReturnSuccess);
    assert(bgscanCalls == 0 && drv.timer.delay == 10);

    // 2. Directed SSID scan runs live on hardware:
    sd.ssid_len = 6;
    memcpy(sd.ssid, "Hidden", 6);
    assert(drv.setSCAN_REQ(nullptr, &sd) == kIOReturnSuccess);
    assert(bgscanCalls == 1 && drv.timer.delay == 100);
    assert(!AirportWCL::liveBgscanInfraRealtimeFlag());

    sm.ssid_count = 2;
    sm.ssids[1].ssid_len = 6;
    memcpy(sm.ssids[1].ssid_bytes, "Hidden", 6);
    assert(drv.setSCAN_REQ_MULTIPLE(nullptr, &sm) == kIOReturnSuccess);
    assert(bgscanCalls == 2 && drv.timer.delay == 100);

    // 3. Weak RSSI (-72 dBm) non-directed scan runs live with fragmented {28, true, 120} timing!
    sd.ssid_len = 0;
    drv.hal.bss.ni_rssi = 28; // -72 dBm
    assert(drv.setSCAN_REQ(nullptr, &sd) == kIOReturnSuccess);
    assert(bgscanCalls == 3);
    assert(lastTiming.maxOutTU == 28 && lastTiming.fragmented && lastTiming.suspendTU == 120);
    assert(!AirportWCL::liveBgscanInfraRealtimeFlag());

    AirportWCL::resetSplitScanBurst(drv.fNetIf, true);
    return 0;
}
"""
        )
        self.compile_run(src)

    def test_v253_iolinkstatus_mirroring_and_preview103_guard(self):
        v2_src = (support.ROOT / "AirportItlwm/AirportItlwmV2.cpp").read_text()
        eth_src = (support.ROOT / "AirportItlwm/AirportItlwmEthernetInterface.cpp").read_text()
        # Preserve Preview 103 invariant: never reintroduce unconditional packet reporting.
        self.assertNotIn("recordOutputPacket", v2_src)
        self.assertNotIn("recordInputPacket", eth_src)

        mirror_fn = definition("AirportItlwm/AirportItlwmV2.cpp", "AirportItlwm::mirrorLinkStatusProperty")
        set_link_fn = definition("AirportItlwm/AirportItlwmV2.cpp", "AirportItlwm::setLinkStatus")

        src = (
            r"""
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>

#define KERNEL 1
#define AIRPORT_WCL 1
#define __MAC_15_2 150200
#define __IO80211_TARGET __MAC_15_2
#define __PRIVATE_SPI__ 1

using UInt32 = uint32_t;
using UInt64 = uint64_t;
using IOReturn = int;
using OSObject = struct OSObjectStub;
struct IONetworkMedium {};
struct OSData {};
using ifnet_t = void *;

#include "AirportItlwm/WCL/WCL.hpp"
#define kIOLinkStatus "IOLinkStatus"
enum {
    kIONetworkLinkValid = 1,
    kIONetworkLinkActive = 2,
    kIONetworkLinkNoNetworkChange = 4,
    kIO80211NetworkLinkUp = 1,
    kIO80211NetworkLinkDown = 0
};

static uint64_t lastBaudrate = 0;
static uint32_t lastSndqMaxlen = 0;
static unsigned ifqFlushes = 0;
static unsigned mqPurges = 0;
static void ifnet_set_baudrate(ifnet_t, uint64_t rate) { lastBaudrate = rate; }
static void ifnet_set_sndq_maxlen(ifnet_t, uint32_t q) { lastSndqMaxlen = q; }
static void ifq_flush(int *) { ++ifqFlushes; }
static void mq_purge(int *) { ++mqPurges; }

struct _ifnet { int if_snd = 0; };
struct ieee80211_node { uint32_t ni_txrate_kbps = 780000; };
struct ieee80211com {
    struct { _ifnet ac_if; } ic_ac;
    ieee80211_node *ic_bss = nullptr;
    int ic_mgtq = 0;
    uintptr_t ic_deauth_reason = 0;
};
struct HalStub {
    ieee80211com ic;
    ieee80211_node bss;
    HalStub() { ic.ic_bss = &bss; }
    ieee80211com *get80211Controller() { return &ic; }
};
struct PropTarget {
    bool hasLinkStatus = false;
    unsigned long long linkStatusVal = 0;
    unsigned int linkStatusBits = 0;
    unsigned setPropertyCalls = 0;
    bool setProperty(const char *key, unsigned long long val, unsigned int bits) {
        if (strcmp(key, kIOLinkStatus) == 0) {
            hasLinkStatus = true;
            linkStatusVal = val;
            linkStatusBits = bits;
            ++setPropertyCalls;
        }
        return true;
    }
};
struct BSDInterfaceStub : PropTarget {
    int dummyIfnet = 1;
    unsigned startOut = 0, stopOut = 0, flushOut = 0;
    ifnet_t getIfnet() { return &dummyIfnet; }
    void startOutputThread() { ++startOut; }
    void stopOutputThread() { ++stopOut; }
    void flushOutputQueue() { ++flushOut; }
};
struct AirportItlwmSkywalkInterface : PropTarget {
    unsigned syncBwCalls = 0;
    void syncInfraDataBandwidths() { ++syncBwCalls; }
};
struct CommandGateStub {
    unsigned actions = 0;
    void *lastArg0 = nullptr;
    void runAction(IOReturn (*)(OSObject *, void *, void *, void *, void *), void *a0, void *) {
        ++actions;
        lastArg0 = a0;
    }
};
struct IO80211ControllerBase {
    UInt32 superStatus = 0;
    UInt64 superSpeed = 0;
    unsigned superCalls = 0;
    IONetworkMedium med;
    const IONetworkMedium *getCurrentMedium() const { return &med; }
    bool setLinkStatus(UInt32 status, const IONetworkMedium * = nullptr, UInt64 speed = 0, OSData * = nullptr) {
        superStatus = status;
        superSpeed = speed;
        ++superCalls;
        return true;
    }
};

#define super IO80211ControllerBase
struct AirportItlwm : IO80211ControllerBase {
    HalStub hal;
    HalStub *fHalService = &hal;
    BSDInterfaceStub bsd;
    BSDInterfaceStub *bsdInterface = &bsd;
    AirportItlwmSkywalkInterface netIf;
    AirportItlwmSkywalkInterface *fNetIf = &netIf;
    CommandGateStub gate;
    UInt32 currentStatus = 0;
    bool wclLinkStatusDeferred = false;
    UInt32 wclDeferredLinkStatus = 0;
    UInt64 wclDeferredLinkSpeed = 0;
    void clearDeferredLinkStatus() {
        wclLinkStatusDeferred = false;
        wclDeferredLinkStatus = 0;
        wclDeferredLinkSpeed = 0;
    }

    CommandGateStub *getCommandGate() { return &gate; }
    static IOReturn setLinkStateGated(OSObject *, void *, void *, void *, void *) { return 0; }
    void mirrorLinkStatusProperty(UInt32 status);
    bool setLinkStatus(UInt32 status, const IONetworkMedium *activeMedium = 0,
                       UInt64 speed = 0, OSData *data = 0);
};

"""
            + mirror_fn
            + "\n\n"
            + set_link_fn
            + r"""

int main() {
    AirportItlwm ctrl;

    // 1. Initial link valid (down): IOLinkStatus=1 mirrored onto both bsdInterface (en1) & fNetIf!
    assert(ctrl.setLinkStatus(kIONetworkLinkValid));
    assert(ctrl.superStatus == 1);
    assert(ctrl.bsd.hasLinkStatus && ctrl.bsd.linkStatusVal == 1 && ctrl.bsd.linkStatusBits == 32);
    assert(ctrl.netIf.hasLinkStatus && ctrl.netIf.linkStatusVal == 1 && ctrl.netIf.linkStatusBits == 32);

    // 2. Link up (valid | active = 3): IOLinkStatus=3 mirrored onto both + baudrate & bw synced!
    assert(ctrl.setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive));
    assert(ctrl.superStatus == 3 && ctrl.superSpeed == 780000000ULL);
    assert(ctrl.bsd.linkStatusVal == 3 && ctrl.bsd.linkStatusBits == 32);
    assert(ctrl.netIf.linkStatusVal == 3 && ctrl.netIf.linkStatusBits == 32);
    assert(lastBaudrate == 780000000ULL && lastSndqMaxlen == 2048);
    assert(ctrl.netIf.syncBwCalls == 1);

    // 3. Same-status speed refresh keeps IOLinkStatus=3 mirrored:
    assert(ctrl.setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, nullptr, 1733300000ULL));
    assert(ctrl.bsd.linkStatusVal == 3 && ctrl.netIf.linkStatusVal == 3);
    assert(lastBaudrate == 1733300000ULL);

    // 4. Link down (valid = 1): IOLinkStatus drops cleanly back to 1 on both!
    assert(ctrl.setLinkStatus(kIONetworkLinkValid));
    assert(ctrl.bsd.linkStatusVal == 1 && ctrl.netIf.linkStatusVal == 1);

    // 5. Null bsdInterface / fNetIf safety:
    ctrl.bsdInterface = nullptr;
    ctrl.fNetIf = nullptr;
    assert(ctrl.setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive));
    return 0;
}
"""
        )
        self.compile_run(src)

    def test_v253_kext_freestanding_abi_zero_cxa_guards(self):
        probe_cpp = r"""
#define __MAC_15_2 150200
#define __IO80211_TARGET __MAC_15_2
#include "AirportItlwm/WCL/WCL.hpp"

extern "C" int v253_wcl_kext_abi_probe(const void *owner, uint64_t pkts, uint64_t nowUS) {
    auto &burst = AirportWCL::splitScanBurstFor(owner);
    const bool rt = burst.realtime.sample(pkts, nowUS);
    const bool thr = AirportWCL::shouldThrottleAssociatedBgscan(
        0, nowUS, -44, 45000000ULL, -68, false, true, rt);
    AirportWCL::ScanTiming timing = {};
    {
        AirportWCL::ScopedLiveBgscanInfraRealtime guard(rt);
        timing = AirportWCL::scanTiming(0, true, true);
    }
    AirportWCL::resetSplitScanBurst(owner, true);
    return int(rt) + int(thr) + int(timing.maxOutTU) + int(timing.fragmented);
}
"""
        with tempfile.TemporaryDirectory(prefix="v253-wcl-kext-abi-") as tmp:
            src_path = Path(tmp) / "probe.cpp"
            obj_path = Path(tmp) / "probe.o"
            src_path.write_text(probe_cpp)
            subprocess.run(
                [
                    "xcrun",
                    "clang++",
                    "-arch",
                    "x86_64",
                    "-std=c++14",
                    "-O2",
                    "-mkernel",
                    "-fapple-kext",
                    "-fno-exceptions",
                    "-fno-rtti",
                    "-I",
                    str(support.ROOT),
                    "-c",
                    str(src_path),
                    "-o",
                    str(obj_path),
                ],
                check=True,
            )
            nm_out = subprocess.check_output(["xcrun", "nm", "-u", str(obj_path)], text=True)
            self.assertNotIn("__cxa_guard_acquire", nm_out)
            self.assertNotIn("__cxa_guard_release", nm_out)


if __name__ == "__main__":
    unittest.main()
