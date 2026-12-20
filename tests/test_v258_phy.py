"""v2.5.8 PHY, RX A-MSDU, RX reorder, QuZ-68 RX rate decode, and TX outputStart tests."""

import re
import unittest

import test_awdl_preview116_infra as p116
import test_regressions as support
from iwx_firmware import declarations as firmware_declarations, receive_diagnostics
from test_offline import definition


class V258PhyRegressions(unittest.TestCase):
    compile_run = support.Regressions.compile_run

    def test_v258_rx_amsdu_cap_and_singleton_tvqm_invariants(self):
        iwx_src = (support.ROOT / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
        attach_src = definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_attach")
        add_sta_src = definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_add_sta_cmd")
        self.assertIn("IEEE80211_C_AMSDU_IN_AMPDU", attach_src)
        self.assertIn("IEEE80211_C_TX_AMPDU_SETUP_IN_HW", attach_src)
        self.assertIn("tid_disable_tx = htole16(0xffffU)", add_sta_src)
        self.assertNotIn("iwx_sta_tx_agg", iwx_src)

        rx_addba = definition("itl80211/openbsd/net80211/ieee80211_input.c", "ieee80211_recv_addba_req")
        tx_addba = definition("itl80211/openbsd/net80211/ieee80211_proto.c", "ieee80211_addba_request")
        self.assertIn("if (ic->ic_caps & IEEE80211_C_AMSDU_IN_AMPDU)", rx_addba)
        self.assertIn("if ((ic->ic_caps & IEEE80211_C_TX_AMPDU_SETUP_IN_HW)", tx_addba)

    def test_v258_rx_reorder_25ms_and_awdl_llw_preserved(self):
        extra = p116.INFRA_HELPERS + r"""
static_assert(RX_REORDER_BUF_TIMEOUT_MQ_USEC == 25000ULL,
              "Station 0 RX reorder timeout must be 25 ms");

int main() {
    for (uint8_t tid : {uint8_t(0), uint8_t(1), uint8_t(4), uint8_t(6)}) {
        ItlIwx d;
        const unsigned baid = startInfra(d, tid, 100, 64);
        auto &buf = d.com.sc_rxba_data[baid].reorder_buf;
        const uint64_t t0 = nowUS;
        auto p101 = infraPacket(d, tid, 101, uint16_t(1000 + tid));
        receiveInfra(d, p101.get(), baid, 101, 100);
        assert(buf.reorder_timer->deadline == t0 + 25000ULL);
        fireReorderTimer(buf);
        assert((d.apDelivered == std::vector<uint16_t>{uint16_t(1000 + tid)}) && p101->frees == 1);
    }
    {
        ItlIwx d;
        auto r0 = request(d, 0, 0, 300);
        auto r7 = request(d, 0, 7, 400);
        const unsigned b0 = start(d, r0);
        const unsigned b7 = start(d, r7);
        const uint64_t t0 = nowUS;
        auto awdlPkt = packet(d, r0, 301, 0xaa);
        auto llwPkt = packet(d, r7, 401, 0xbb);
        receive(d, awdlPkt.get(), b0, 301, 300);
        receive(d, llwPkt.get(), b7, 401, 400);
        assert(d.com.sc_rxba_data[b0].reorder_buf.reorder_timer->deadline == t0 + 25000ULL);
        assert(d.com.sc_rxba_data[b7].reorder_buf.reorder_timer->deadline == t0 + 8000ULL);
        fireReorderTimer(d.com.sc_rxba_data[b7].reorder_buf);
        fireReorderTimer(d.com.sc_rxba_data[b0].reorder_buf);
        assert(awdlPkt->frees == 1 && llwPkt->frees == 1);
    }
    return 0;
}
"""
        self.compile_run(p116._build_infra_ba_harness(extra))

    def test_v258_quz68_rx_rate_v2_notif_ver_decode(self):
        header = "itl80211/openbsd/net80211/ieee80211.h"
        input_path = "itl80211/openbsd/net80211/ieee80211_input.c"
        driver = "itlwm/hal_iwx/ItlIwx.cpp"
        header_routines = "\n".join(
            definition(header, name)
            for name in (
                "ieee80211_has_seq",
                "ieee80211_has_addr4",
                "ieee80211_has_qos",
                "ieee80211_has_htc",
                "ieee80211_get_qos",
            )
        ) + "\n" + definition(input_path, "ieee80211_get_hdrlen")
        driver_routines = (
            definition(input_path, "ieee80211_sta_foreign_disconnect")
            + "\n"
            + "\n".join(
                definition(driver, "ItlIwx::" + name)
                for name in (
                    "observeAWDLReceiveDescriptor",
                    "formatAWDLReceiveDiagnostics",
                    "iwx_rx_mpdu_mq",
                    "iwx_rxmq_get_signal_strength",
                )
            )
        )

        harness = r"""
#define AIRPORT_WCL
#define AIRPORT_TEST_RX_NOTIF_VER
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <sys/time.h>
#include <vector>
#include <libkern/OSByteOrder.h>
#include "AirportItlwm/AWDL/DataFrame.hpp"
#include "AirportItlwm/AWDL/BlockAck.hpp"
#include "AirportItlwm/AWDL/RadioState.hpp"

#define htole16 OSSwapHostToLittleInt16
#define htole32 OSSwapHostToLittleInt32
#define le16toh OSSwapLittleToHostInt16
#define letoh16 OSSwapLittleToHostInt16
#define le32toh OSSwapLittleToHostInt32
#define le64toh OSSwapLittleToHostInt64
#define MIN(a, b) std::min((a), (b))
#define MAX(a, b) std::max((a), (b))
#define IC2IFP(ic) (&(ic)->ifp)
#define mtod(m, t) reinterpret_cast<t>((m)->data)
#define IEEE80211_ADDR_EQ(a, b) (std::memcmp((a), (b), 6) == 0)
#define _KASSERT assert

struct Packet { uint8_t *data; size_t length, total; unsigned frees; };
using mbuf_t = Packet *;
static size_t mbuf_len(mbuf_t m) { return m->length; }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->total; }
static void *mbuf_data(mbuf_t m) { return m->data; }
static void mbuf_freem(mbuf_t m) { assert(m->frees++ == 0); }
static void mbuf_setdata(mbuf_t m, void *p, size_t n) { m->data = static_cast<uint8_t *>(p); m->length = n; }
static void mbuf_pkthdr_setlen(mbuf_t m, size_t n) { m->total = n; }
static void mbuf_setlen(mbuf_t m, size_t n) { m->length = n; }
static void mbuf_adj(mbuf_t m, size_t n) { m->data += n; m->length -= n; m->total -= n; }

enum {
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 2,
    IEEE80211_FC0_TYPE_MASK = 0x0c,
    IEEE80211_FC0_TYPE_CTL = 4,
    IEEE80211_FC0_TYPE_DATA = 8,
    IEEE80211_FC0_TYPE_MGT = 0,
    IEEE80211_FC0_SUBTYPE_MASK = 0xf0,
    IEEE80211_FC0_SUBTYPE_CTS = 0xc0,
    IEEE80211_FC0_SUBTYPE_ACK = 0xd0,
    IEEE80211_FC0_SUBTYPE_QOS = 0x80,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_FC0_SUBTYPE_DISASSOC = 0xa0,
    IEEE80211_FC1_DIR_MASK = 3,
    IEEE80211_FC1_DIR_DSTODS = 3,
    IEEE80211_FC1_DIR_FROMDS = 2,
    IEEE80211_FC1_ORDER = 0x80,
    IEEE80211_CCMP_HDRLEN = 8,
    IEEE80211_ADDR_LEN = 6,
    IEEE80211_CATEG_BA = 3,
    IEEE80211_RXI_HWDEC_SAME_PN = 1,
    IEEE80211_QOS_AMSDU = 0x80,
};

using u8 = uint8_t;
using __le16 = uint16_t;
using __be16 = uint16_t;
using __le32 = uint32_t;
using __le64 = uint64_t;
#define offsetofend(t, m) (offsetof(t, m) + sizeof(((t *)0)->m))

// FIRMWARE DECLARATIONS

struct ieee80211_frame { uint8_t i_fc[2], i_dur[2], i_addr1[6], i_addr2[6], i_addr3[6], i_seq[2]; };
static const uint8_t etherbroadcastaddr[6] = {255, 255, 255, 255, 255, 255};
struct ieee80211_frame_cts { uint8_t bytes[10]; };
struct ieee80211_frame_ack { uint8_t bytes[10]; };
struct ieee80211_frame_min { uint8_t bytes[16]; };
struct ieee80211_qosframe { ieee80211_frame h; uint8_t i_qos[2]; };
struct ieee80211_qosframe_addr4 { ieee80211_frame h; uint8_t addr4[6]; uint8_t i_qos[2]; };

// HEADER ROUTINES

struct Stats { int inputErrors; };
struct Ifnet { Stats stats; Stats *netStat = &stats; };
struct ieee80211_node { uint8_t ni_bssid[6] = {2, 0xaa, 0xbb, 0xcc, 0xdd, 1}; };
struct ieee80211com {
    int ic_opmode = IEEE80211_M_STA, ic_max_rssi = 100;
    uint8_t ic_myaddr[6] = {2, 0, 0, 0, 0, 1};
    ieee80211_node bss;
    ieee80211_node *ic_bss = &bss;
    struct { int is_rx_tooshort, is_rx_wrongbss; } ic_stats = {};
    Ifnet ifp;
};
struct iwx_softc {
    ieee80211com sc_ic;
    int sc_device_family = IWX_DEVICE_FAMILY_22000;
    uint8_t rxMpduNotifVer = 4;
};
struct ieee80211_rxinfo { int rxi_flags, rxi_rssi, rxi_chan; uint32_t rxi_tstamp; };
struct mbuf_list {};

static uint64_t gNowUS = 50000000ULL;
static void getmicrouptime(timeval *t) {
    t->tv_sec = long(gNowUS / 1000000ULL);
    t->tv_usec = int(gNowUS % 1000000ULL);
}

// RX DIAGNOSTIC DECLARATIONS

struct ItlIwx {
    iwx_softc com = {};
    uint64_t dmaEpoch = 1;
    AirportAWDL::DataReceiveState awdlData = {};
    AirportAWDL::RadioState awdlRadio = {};
    uint64_t awdlNonAPDataDropped = 0;
    IwxAWDLReceiveDiagnostics awdlReceiveDiagnostics = {};
    bool acceptReordered = false;

    uint8_t iwx_lookup_notif_ver(iwx_softc *sc, uint8_t grp, uint8_t cmd) {
        assert(grp == IWX_LEGACY_GROUP && cmd == IWX_REPLY_RX_MPDU_CMD);
        return sc->rxMpduNotifVer;
    }
    void observeAWDLReceiveDescriptor(const iwx_rx_mpdu_desc *, size_t);
    void formatAWDLReceiveDiagnostics(char *, size_t) const;
    int iwx_rxmq_get_signal_strength(iwx_softc *, iwx_rx_mpdu_desc *);
    void iwx_rx_mpdu_mq(iwx_softc *, mbuf_t, void *, size_t, mbuf_list *);
    bool receiveAWDLReordered(mbuf_t m, iwx_rx_mpdu_desc *, mbuf_list *) {
        if (!acceptReordered) return false;
        mbuf_freem(m);
        return true;
    }
    bool receiveAWDL(mbuf_t, iwx_rx_mpdu_desc *) {
        ++awdlData.valid;
        return true;
    }
    void publishAWDLReceive() {}
    int iwx_rx_hwdecrypt(iwx_softc *, mbuf_t, uint16_t, ieee80211_rxinfo *) { return 0; }
    int iwx_detect_duplicate(iwx_softc *, mbuf_t, iwx_rx_mpdu_desc *, ieee80211_rxinfo *) { return 0; }
    int iwx_rx_reorder(iwx_softc *, mbuf_t, int, iwx_rx_mpdu_desc *, int, int, uint32_t, ieee80211_rxinfo *, mbuf_list *) { return 0; }
    void iwx_rx_frame(iwx_softc *, mbuf_t m, int, uint16_t, int, int, uint32_t, ieee80211_rxinfo *, mbuf_list *) { mbuf_freem(m); }
};

// DRIVER ROUTINES

static void feedData(ItlIwx &d, uint32_t rateV1, uint32_t rateV3, bool bar = false) {
    const size_t descSize = d.com.sc_device_family >= IWX_DEVICE_FAMILY_AX210 ?
        sizeof(iwx_rx_mpdu_desc) : IWX_RX_DESC_SIZE_V1;
    const size_t bodyLen = bar ? 20 : 40;
    std::vector<uint8_t> raw(descSize + bodyLen, 0);
    auto *desc = reinterpret_cast<iwx_rx_mpdu_desc *>(raw.data());
    desc->mpdu_len = htole16(bodyLen);
    desc->status = htole16(IWX_RX_MPDU_RES_STATUS_CRC_OK | IWX_RX_MPDU_RES_STATUS_OVERRUN_OK);
    if (d.com.sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        desc->v3.rate_n_flags = htole32(rateV3);
    else
        desc->v1.rate_n_flags = htole32(rateV1);
    raw[descSize] = bar ? 0x84 : 0x88;
    Packet pkt = {raw.data(), raw.size(), raw.size(), 0};
    d.iwx_rx_mpdu_mq(&d.com, &pkt, raw.data(), raw.size(), nullptr);
    assert(pkt.frees == 1);
}

int main() {
    // 1. QuZ-68 (IWX_DEVICE_FAMILY_22000, desc v1, REPLY_RX_MPDU_CMD notif_ver == 4):
    //    must read desc->v1.rate_n_flags and decode as v2 rate_n_flags!
    {
        ItlIwx d;
        d.awdlRadio.mac = true;
        d.com.sc_device_family = IWX_DEVICE_FAMILY_22000;
        d.com.rxMpduNotifVer = 4;

        // 0x01c212 = v2 HT MCS 2, NSS 2, 20 MHz, LGI = 39000 kbps
        feedData(d, 0x01c212U, 0xdeadbeefU, false);
        assert(d.awdlRadio.lastRXRateFlags == 0x01c212U);
        assert(d.awdlRadio.lastRXRateKbps == 39000U);
        assert(d.awdlRadio.peakRXRateKbps == 39000U);

        // 0x11c214 = v2 HT MCS 4, NSS 2, 20 MHz, SGI = 86666 kbps
        feedData(d, 0x11c214U, 0xdeadbeefU, false);
        assert(d.awdlRadio.lastRXRateFlags == 0x11c214U);
        assert(d.awdlRadio.lastRXRateKbps == 86666U);
        assert(d.awdlRadio.peakRXRateKbps == 86666U);

        // BAR (0x84) reordered path uses the same notif_ver >= 4 v2 rate decode:
        d.acceptReordered = true;
        feedData(d, 0x01c212U, 0xdeadbeefU, true);
        assert(d.awdlRadio.lastRXRateKbps == 39000U);
    }

    // 2. Older 22000 firmware (notif_ver < 4 or UNKNOWN) keeps v1 rate_n_flags decoding:
    {
        ItlIwx d;
        d.awdlRadio.mac = true;
        d.com.sc_device_family = IWX_DEVICE_FAMILY_22000;
        d.com.rxMpduNotifVer = 3;
        // 0x00c102 = v1 HT MCS 2, NSS 1, 20 MHz, LGI = 19500 kbps
        feedData(d, 0x00c102U, 0U, false);
        assert(d.awdlRadio.lastRXRateKbps == 19500U);

        d.com.rxMpduNotifVer = IWX_FW_CMD_VER_UNKNOWN;
        feedData(d, 0x00c102U, 0U, false);
        assert(d.awdlRadio.lastRXRateKbps == 19500U);
    }

    // 3. AX210+ (rxDescV3 == true) reads desc->v3.rate_n_flags and decodes as v2:
    {
        ItlIwx d;
        d.awdlRadio.mac = true;
        d.com.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        d.com.rxMpduNotifVer = IWX_FW_CMD_VER_UNKNOWN;
        feedData(d, 0x00000000U, 0x11c214U, false);
        assert(d.awdlRadio.lastRXRateFlags == 0x11c214U);
        assert(d.awdlRadio.lastRXRateKbps == 86666U);
    }
    return 0;
}
"""
        src = (
            harness.replace("// RX DIAGNOSTIC DECLARATIONS", receive_diagnostics())
            .replace("// HEADER ROUTINES", header_routines)
            .replace("// DRIVER ROUTINES", driver_routines)
        )
        active = re.sub(r"#if NBPFILTER > 0\n.*?#endif", "", src, flags=re.S)
        fw = firmware_declarations(
            ("iwx_rx_mpdu_desc_v1", "iwx_rx_mpdu_desc_v3", "iwx_rx_mpdu_desc"),
            active,
        )
        self.compile_run(src.replace("// FIRMWARE DECLARATIONS", fw))

    def test_v258_output_start_128_batch_256_cap_and_txflush_wake(self):
        v2_methods = "\n".join(
            definition("AirportItlwm/AirportItlwmV2.cpp", "AirportItlwm::" + name)
            for name in ("outputStart", "enqueuePacket")
        )
        flush_src = definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_flush_sta")
        src = r"""
#define AIRPORT_WCL
#define __PRIVATE_SPI__
#define __MAC_15_2 150200
#define __IO80211_TARGET __MAC_15_2
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <deque>
#include <vector>

#define MIN(a, b) std::min((a), (b))
#define XYLog(...) ((void)0)
#define splassert(x) ((void)0)
#define IPL_NET 0
#define IFF_RUNNING 0x40
#define IEEE80211_S_RUN 4
#define IEEE80211_S_INIT 0
#define IWX_FLAG_TXFLUSH (1U << 0)
#define IWX_FLAG_SHUTDOWN (1U << 1)
#define IWX_STATION_ID 0

using UInt32 = uint32_t;
using IOOptionBits = uint32_t;
using IOReturn = int;
enum { kIOReturnSuccess = 0, kIOReturnNoResources = -536870210,
       kIOReturnOutputSuccess = 0, kIOReturnOutputDropped = 1 };
enum { MBUF_TYPE_FREE = 0, MBUF_TYPE_DATA = 1, MBUF_PKTHDR = 0x02 };

struct FakeMbuf { int type = MBUF_TYPE_DATA; int flags = MBUF_PKTHDR; FakeMbuf *next = nullptr; };
using mbuf_t = FakeMbuf *;
static int mbuf_type(mbuf_t m) { return m->type; }
static int mbuf_flags(mbuf_t m) { return m->flags; }
static mbuf_t mbuf_nextpkt(mbuf_t m) { return m->next; }
static void mbuf_setnextpkt(mbuf_t m, mbuf_t n) { m->next = n; }

struct FakePacketQueue {
    std::deque<mbuf_t> q;
    uint32_t cap = 2048;
    uint32_t getCapacity() const { return cap; }
    uint32_t getSize() const { return uint32_t(q.size()); }
    bool enqueue(mbuf_t m) {
        if (q.size() >= cap) return false;
        q.push_back(m);
        return true;
    }
    bool lockEnqueue(mbuf_t m) { return enqueue(m); }
    mbuf_t dequeue() {
        if (q.empty()) return nullptr;
        mbuf_t m = q.front();
        q.pop_front();
        return m;
    }
};

struct _ifqueue { FakePacketQueue *queue = nullptr; int ifq_oactive = 0; };
static bool ifq_empty(const _ifqueue *ifq) { return !ifq->queue || ifq->queue->getSize() == 0; }
static uint32_t ifq_len(const _ifqueue *ifq) { return ifq->queue ? ifq->queue->getSize() : 0; }
static bool ifq_is_oactive(const _ifqueue *ifq) { return ifq->ifq_oactive != 0; }
static void ifq_enqueue(_ifqueue *ifq, mbuf_t m) { assert(ifq->queue->enqueue(m)); }

struct IONetworkInterface {
    std::deque<mbuf_t> pending;
    unsigned signals = 0;
    IOReturn dequeueOutputPackets(uint32_t maxCount, mbuf_t *head) {
        *head = nullptr;
        mbuf_t tail = nullptr;
        uint32_t n = 0;
        while (n < maxCount && !pending.empty()) {
            mbuf_t m = pending.front();
            pending.pop_front();
            m->next = nullptr;
            if (!*head) *head = m;
            else tail->next = m;
            tail = m;
            ++n;
        }
        return kIOReturnSuccess;
    }
    void signalOutputThread() { ++signals; }
};

struct _ifnet {
    _ifqueue if_snd = {};
    void (*if_start)(_ifnet *) = nullptr;
    uint32_t if_flags = IFF_RUNNING;
    IONetworkInterface *iface = nullptr;
    struct { uint64_t outputErrors = 0; } *netStat = nullptr;
};

struct ieee80211com {
    int ic_state = IEEE80211_S_RUN;
    struct { _ifnet ac_if; } ic_ac;
    _ifnet &ic_if = ic_ac.ac_if;
};

struct iwx_node {};
struct iwx_softc {
    ieee80211com sc_ic;
    uint32_t sc_flags = 0;
    int sc_generation = 1;
    int ns_nstate = IEEE80211_S_RUN;
};

struct AWDLStub {
    IOReturn submitOutputPackets(bool) { return kIOReturnSuccess; }
};

struct ItlIwx {
    iwx_softc com = {};
    FakePacketQueue pq = {};
    unsigned startCalls = 0;
    bool holdInIfSnd = false;
    int drainCalls = 0;
    int flushTidCalls = 0;

    static void startCb(_ifnet *ifp) {
        auto *self = gSelf;
        ++self->startCalls;
        if (self->holdInIfSnd || (self->com.sc_flags & IWX_FLAG_TXFLUSH))
            return;
        while (!ifq_empty(&ifp->if_snd))
            (void)ifp->if_snd.queue->dequeue();
    }
    static ItlIwx *gSelf;

    ItlIwx() {
        gSelf = this;
        com.sc_ic.ic_ac.ac_if.if_snd.queue = &pq;
        com.sc_ic.ic_ac.ac_if.if_start = startCb;
    }
    ieee80211com *get80211Controller() { return &com.sc_ic; }
    int iwx_drain_sta(iwx_softc *, iwx_node *, int) { ++drainCalls; return 0; }
    int iwx_flush_sta_tids(iwx_softc *, int, uint16_t) { ++flushTidCalls; return 0; }
    int iwx_flush_sta(iwx_softc *, iwx_node *);
};
ItlIwx *ItlIwx::gSelf = nullptr;

struct AirportItlwm {
    ItlIwx hal;
    ItlIwx *fHalService = &hal;
    IONetworkInterface en1BSD, awdlIf, llwIf;
    IONetworkInterface *awdlBSD = &awdlIf;
    IONetworkInterface *llwBSD = &llwIf;
    AWDLStub awdl;
    AWDLStub *awdlInterface = &awdl;
    struct IwmAWDLStub { IOReturn submitOutputPackets() { return kIOReturnSuccess; } };
    IwmAWDLStub *iwmAWDLInterface = nullptr;

    AirportItlwm() { hal.com.sc_ic.ic_ac.ac_if.iface = &en1BSD; }
    void freePacket(mbuf_t m) { m->type = MBUF_TYPE_FREE; }
    UInt32 enqueuePacket(mbuf_t m);
    IOReturn outputStart(IONetworkInterface *interface, IOOptionBits options);
};

// PRODUCTION

int main() {
    AirportItlwm drv;
    std::vector<FakeMbuf> pool(400);
    for (auto &p : pool) drv.en1BSD.pending.push_back(&p);

    // 1. Simulate TXFLUSH blocking _iwx_start_task while outputStart fills 256-pkt staging cap:
    drv.hal.com.sc_flags |= IWX_FLAG_TXFLUSH;
    assert(drv.outputStart(&drv.en1BSD, 0) == kIOReturnSuccess);
    assert(drv.hal.pq.getSize() == 128);
    assert(drv.outputStart(&drv.en1BSD, 0) == kIOReturnNoResources);
    assert(drv.hal.pq.getSize() == 256);

    // 2. When iwx_flush_sta finishes in RUN state, it clears TXFLUSH, drains if_snd, and signals output thread:
    iwx_node node = {};
    const unsigned startsBefore = drv.hal.startCalls;
    assert(drv.hal.iwx_flush_sta(&drv.hal.com, &node) == 0);
    assert((drv.hal.com.sc_flags & IWX_FLAG_TXFLUSH) == 0);
    assert(drv.hal.pq.getSize() == 0);
    assert(drv.hal.startCalls == startsBefore + 1);
    assert(drv.en1BSD.signals == 1);

    // 3. When shutting down / leaving RUN, iwx_flush_sta must NOT restart TX or signal output thread:
    drv.hal.com.sc_flags |= IWX_FLAG_SHUTDOWN;
    const unsigned startsBeforeStop = drv.hal.startCalls;
    const unsigned signalsBeforeStop = drv.en1BSD.signals;
    assert(drv.hal.iwx_flush_sta(&drv.hal.com, &node) == 0);
    assert(drv.hal.startCalls == startsBeforeStop);
    assert(drv.en1BSD.signals == signalsBeforeStop);
    return 0;
}
"""
        self.compile_run(src.replace("// PRODUCTION", v2_methods + "\n" + flush_src))


if __name__ == "__main__":
    unittest.main()
