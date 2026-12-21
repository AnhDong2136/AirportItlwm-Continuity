"""Production-routine tests for gated host LAR MCC updates from setCOUNTRY_CODE."""

import re
import unittest

import test_regressions as support
from iwx_firmware import declarations
from test_offline import definition


def _regulatory_harness(test_body: str) -> str:
    driver = (support.ROOT / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
    tables = "\n".join(
        re.search(r"(?:static )?const uint8_t " + name + r"\[\] = \{.*?\};", driver, re.S)[0]
        for name in ("iwx_nvm_channels_8000", "iwx_nvm_channels_uhb")
    )
    local_macros = "\n".join(
        re.findall(
            r"^#define IWX_(?:LAST_2GHZ_HT_PLUS|FIRST_2GHZ_HT_MINUS|NUM_2GHZ_CHANNELS)\b.*",
            driver,
            re.M,
        )
    )
    routines = "\n".join([
        local_macros,
        tables,
        definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_init_channel_map"),
        definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_mcc_update"),
        definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::requestHostRegulatoryCountry"),
        definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_mcc_task"),
        definition("itlwm/hal_iwx/ItlIwx.cpp", "ItlIwx::iwx_send_update_mcc_cmd"),
        definition("itlwm/hal_iwx/ItlIwxAWDL.cpp", "ItlIwx::awdlChannelAllowed"),
    ])
    base = (support.ROOT / "tests/fixtures/iwx_regulatory.cpp").read_text()
    base = base.replace(
        "IEEE80211_CHAN_DFS=2048};",
        "IEEE80211_CHAN_DFS=2048,IEEE80211_CHAN_NOADHOC=4096};",
    )
    base = base.replace("// PRODUCTION", "")
    prefix = base.split("#ifdef MCC_TEST", 1)[0]
    src = "#define AIRPORT_WCL 1\n" + prefix + f"""
#define PAGE_SIZE 4096
#define container_of(p, t, m) reinterpret_cast<t *>(p)
using IOReturn = int;
const int kIOReturnSuccess = 0;
enum {{ IEEE80211_S_RUN = 4, IEEE80211_EVT_COUNTRY_CODE_UPDATE = 7 }};
struct OSObject {{}};
struct IOWorkLoop {{
    bool inGateFlag = true;
    bool inGate() const {{ return inGateFlag; }}
}};
struct IOCommandGate {{
    using Action = IOReturn(*)(OSObject *, void *, void *, void *, void *);
    IOWorkLoop *wl = nullptr;
    unsigned runActionCalls = 0;
    int runAction(Action f, void *a = nullptr, void *b = nullptr, void *c = nullptr, void *d = nullptr) {{
        ++runActionCalls;
        const bool prev = wl ? wl->inGateFlag : true;
        if (wl) wl->inGateFlag = true;
        int r = f(nullptr, a, b, c, d);
        if (wl) wl->inGateFlag = prev;
        return r;
    }}
}};
static void *systq = nullptr;
static bool isset(const uint8_t *p, unsigned b) {{ return (p[b / 8] & (1U << (b % 8))) != 0; }}
static void setbit(uint8_t *p, unsigned b) {{ p[b / 8] |= uint8_t(1U << (b % 8)); }}
struct iwx_rx_packet {{
    struct {{ uint8_t group_id = 0; }} hdr;
    uint8_t data[1024] = {{}};
    size_t length = 0;
}};
struct iwx_host_cmd {{
    uint32_t id = 0, flags = 0;
    size_t len[1] = {{}};
    const void *data[1] = {{}};
    size_t resp_pkt_len = 0;
    iwx_rx_packet *resp_pkt = nullptr;
}};
static size_t iwx_rx_packet_payload_len(const iwx_rx_packet *p) {{ return p->length; }}

struct ItlIwx {{
    iwx_softc com;
    IwxRegulatoryState regulatory;
    IOWorkLoop loop;
    IOCommandGate gate;
    iwx_rx_packet reply;
    unsigned sends = 0, frees = 0, events = 0, callbacks = 0, publishes = 0, taskQueues = 0;
    int sendError = 0;
    std::vector<iwx_mcc_update_cmd> commands;
    void *awdlReceiver = this;
    void (*awdlRegulatoryChanged)(void *) = [](void *p) {{
        ++static_cast<ItlIwx *>(p)->callbacks;
    }};

    ItlIwx() {{
        gate.wl = &loop;
        setbit(com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
        setbit(com.sc_ucode_api, IWX_UCODE_TLV_API_WIFI_MCC_UPDATE);
        com.sc_ic.ic_event_handler = [](ieee80211com *ic, int event, void *) {{
            assert(event == IEEE80211_EVT_COUNTRY_CODE_UPDATE);
            ++reinterpret_cast<ItlIwx *>(ic)->events;
        }};
    }}
    IOWorkLoop *getMainWorkLoop() {{ return &loop; }}
    IOCommandGate *getMainCommandGate() {{ return &gate; }}
    void iwx_add_task(iwx_softc *, void *, task *t) {{
        t->queued = true;
        ++taskQueues;
    }}
    void iwx_publish_regulatory(iwx_softc *) {{ ++publishes; }}
    unsigned iwx_lookup_notif_ver(iwx_softc *, unsigned, unsigned) {{ return 5; }}
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *cmd) {{
        assert(cmd->id == IWX_MCC_UPDATE_CMD && cmd->flags == IWX_CMD_WANT_RESP);
        assert(cmd->len[0] == sizeof(iwx_mcc_update_cmd));
        ++sends;
        commands.push_back(*static_cast<const iwx_mcc_update_cmd *>(cmd->data[0]));
        cmd->resp_pkt = &reply;
        return sendError;
    }}
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *c) {{
        ++frees;
        c->resp_pkt = nullptr;
    }}
    void iwx_init_channel_map(iwx_softc *, uint16_t *, uint32_t *, int);
    void iwx_mcc_update(iwx_softc *, iwx_mcc_chub_notif *);
    bool requestHostRegulatoryCountry(const char *alpha2);
    static void iwx_mcc_task(void *);
    int iwx_send_update_mcc_cmd(iwx_softc *, const char *, uint8_t = 0xff);
    bool awdlChannelAllowed(uint32_t channel, uint8_t widthMHz = 20) const;

    void runWorker() {{
        assert(com.mcc_task.queued);
        com.mcc_task.queued = false;
        iwx_mcc_task(&com);
    }}
}};

{routines}

static void put16(uint8_t *p, uint16_t x) {{ p[0] = uint8_t(x); p[1] = uint8_t(x >> 8); }}
static void put32(uint8_t *p, uint32_t x) {{ put16(p, uint16_t(x)); put16(p + 2, uint16_t(x >> 16)); }}

static void buildProfile(ItlIwx &d, uint16_t country, uint8_t source, uint32_t status = 0) {{
    d.reply = {{}};
    const unsigned count = nitems(iwx_nvm_channels_8000);
    const unsigned header = 20;
    d.reply.length = header + 4 * count;
    put32(d.reply.data, status);
    put16(d.reply.data + 4, country);
    put16(d.reply.data + 6, 0x0c);
    d.reply.data[12] = source;
    put32(d.reply.data + 16, count);
    for (unsigned i = 0; i < count; ++i) {{
        const uint8_t ch = iwx_nvm_channels_8000[i];
        uint32_t flags = IWX_NVM_CHANNEL_VALID;
        if (ch <= 13) {{
            flags |= IWX_NVM_CHANNEL_ACTIVE | IWX_NVM_CHANNEL_40MHZ;
        }} else if ((ch >= 36 && ch <= 48) || (ch >= 149 && ch <= 161)) {{
            flags |= IWX_NVM_CHANNEL_GO_CONCURRENT | IWX_NVM_CHANNEL_WIDE |
                     IWX_NVM_CHANNEL_40MHZ | IWX_NVM_CHANNEL_80MHZ;
        }}
        put32(d.reply.data + header + i * 4, flags);
    }}
}}

int main() {{
{test_body}
    return 0;
}}
"""
    return src.replace(
        "// FIRMWARE DECLARATIONS",
        declarations(("iwx_mcc_update_cmd", "iwx_mcc_chub_notif"), src, enums=("IWX_CMD_MODE",)),
    )


class V2513PhyRegulatoryTests(unittest.TestCase):
    compile_run = support.Regressions.compile_run

    def test_host_country_unlocks_world_lar_and_channel_149_once_per_epoch(self):
        body = r"""
    ItlIwx d;
    // Boot into world domain "00" (IWX_MCC_SOURCE_DEFAULT = 7): Ch 149 passive without beacon hint.
    buildProfile(d, 0x3030, IWX_MCC_SOURCE_DEFAULT, 1);
    assert(d.iwx_send_update_mcc_cmd(&d.com, "ZZ") == 0);
    assert(d.regulatory.valid && d.regulatory.mappedMCC == 0x3030);
    assert(!d.awdlChannelAllowed(149, 20));
    assert(!d.awdlChannelAllowed(149, 80));

    // Off-gate host hint "CN" enters command gate, defers to mcc_task without synchronous send.
    d.loop.inGateFlag = false;
    const unsigned sendsBefore = d.sends;
    const unsigned gateBefore = d.gate.runActionCalls;
    assert(d.requestHostRegulatoryCountry("CN"));
    assert(d.gate.runActionCalls == gateBefore + 1);
    assert(d.sends == sendsBefore);
    assert(d.com.mcc_task.queued && d.regulatory.pending);
    assert(d.regulatory.requestedMCC == 0x434e);
    assert(d.regulatory.requestedSource == IWX_MCC_SOURCE_MCC_API);

    // Duplicate "CN" before worker runs does not re-queue.
    assert(!d.requestHostRegulatoryCountry("CN"));
    assert(d.taskQueues == 1);

    // Worker executes IWX_MCC_UPDATE_CMD("CN", IWX_MCC_SOURCE_MCC_API) and unlocks Ch 149 20/80 MHz.
    buildProfile(d, 0x434e, IWX_MCC_SOURCE_MCC_API, 0);
    d.runWorker();
    assert(d.sends == sendsBefore + 1);
    assert(le16toh(d.commands.back().mcc) == 0x434e);
    assert(d.commands.back().source_id == IWX_MCC_SOURCE_MCC_API);
    assert(d.regulatory.mappedMCC == 0x434e);
    assert(d.regulatory.mappedSource == IWX_MCC_SOURCE_MCC_API);
    assert(d.awdlChannelAllowed(149, 20));
    assert(d.awdlChannelAllowed(149, 80));
    assert(!d.com.mcc_task.queued && !d.regulatory.pending);

    // Once firmware holds a confirmed non-world MCC, further host hints are ignored.
    assert(!d.requestHostRegulatoryCountry("US"));
    assert(!d.com.mcc_task.queued);
"""
        self.compile_run(_regulatory_harness(body))

    def test_host_country_validation_no_retry_loop_and_epoch_reset(self):
        body = r"""
    ItlIwx d;
    // Before initial regulatory profile is valid, host hint returns false without latching.
    assert(!d.requestHostRegulatoryCountry("CN"));
    assert(d.regulatory.hostAttemptedMCC == 0);

    buildProfile(d, 0x3030, IWX_MCC_SOURCE_DEFAULT, 1);
    assert(d.iwx_send_update_mcc_cmd(&d.com, "ZZ") == 0);

    // Invalid, lowercase, numeric, synthetic X*, and world ZZ codes are rejected before gate entry.
    d.loop.inGateFlag = false;
    const unsigned gateStart = d.gate.runActionCalls;
    const char *invalid[] = { nullptr, "", "00", "ZZ", "X0", "X2", "X3", "XZ", "x2", "cn", "C1", "1N" };
    for (const char *code : invalid)
        assert(!d.requestHostRegulatoryCountry(code));
    assert(d.gate.runActionCalls == gateStart);
    assert(!d.com.mcc_task.queued);

    // Disabled LAR or shutdown returns false without latching attempt.
    d.loop.inGateFlag = true;
    d.com.sc_nvm.lar_enabled = false;
    assert(!d.requestHostRegulatoryCountry("CN"));
    assert(d.regulatory.hostAttemptedMCC == 0);
    d.com.sc_nvm.lar_enabled = true;
    d.com.sc_flags = IWX_FLAG_SHUTDOWN;
    assert(!d.requestHostRegulatoryCountry("CN"));
    assert(d.regulatory.hostAttemptedMCC == 0);
    d.com.sc_flags = 0;

    // Firmware error (EIO) must not cause worker retry loop or allow repeat "CN" in same epoch.
    assert(d.requestHostRegulatoryCountry("CN"));
    d.sendError = EIO;
    d.runWorker();
    assert(!d.com.mcc_task.queued && !d.regulatory.pending && !d.regulatory.running);
    assert(d.regulatory.mappedMCC == 0x3030);
    assert(!d.requestHostRegulatoryCountry("CN"));

    // Firmware LOW_PRIORITY keeping world "00" also stays 1-shot for that country in this epoch.
    d.sendError = 0;
    assert(d.requestHostRegulatoryCountry("US"));
    buildProfile(d, 0x3030, IWX_MCC_SOURCE_DEFAULT, 5);
    d.runWorker();
    assert(!d.com.mcc_task.queued && !d.regulatory.pending);
    assert(d.regulatory.mappedMCC == 0x3030);
    assert(!d.requestHostRegulatoryCountry("US"));

    // Pending firmware WIFI notification is not clobbered by host hint.
    iwx_mcc_chub_notif wifiNotif = { htole16(0x4a50), IWX_MCC_SOURCE_WIFI, 0 };
    d.iwx_mcc_update(&d.com, &wifiNotif);
    assert(d.regulatory.pending && d.regulatory.requestedSource == IWX_MCC_SOURCE_WIFI);
    assert(!d.requestHostRegulatoryCountry("DE"));
    assert(d.regulatory.requestedMCC == 0x4a50 && d.regulatory.requestedSource == IWX_MCC_SOURCE_WIFI);

    // Reset (new DMA/regulatory epoch) clears hostAttemptedMCC and allows "CN" once again.
    d.regulatory.reset();
    d.com.mcc_task.queued = false;
    buildProfile(d, 0x3030, IWX_MCC_SOURCE_DEFAULT, 1);
    assert(d.iwx_send_update_mcc_cmd(&d.com, "ZZ") == 0);
    assert(d.requestHostRegulatoryCountry("CN"));
    buildProfile(d, 0x434e, IWX_MCC_SOURCE_MCC_API, 0);
    d.runWorker();
    assert(d.regulatory.mappedMCC == 0x434e && d.awdlChannelAllowed(149, 80));

    // Legacy firmware without WIFI_MCC_UPDATE / LAR_MULTI_MCC uses IWX_MCC_SOURCE_OLD_FW.
    ItlIwx legacy;
    memset(legacy.com.sc_ucode_api, 0, sizeof(legacy.com.sc_ucode_api));
    memset(legacy.com.sc_enabled_capa, 0, sizeof(legacy.com.sc_enabled_capa));
    setbit(legacy.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
    buildProfile(legacy, 0x3030, IWX_MCC_SOURCE_DEFAULT, 1);
    assert(legacy.iwx_send_update_mcc_cmd(&legacy.com, "ZZ") == 0);
    assert(legacy.requestHostRegulatoryCountry("CN"));
    assert(legacy.regulatory.requestedSource == IWX_MCC_SOURCE_OLD_FW);
"""
        self.compile_run(_regulatory_harness(body))

    def test_setcountry_code_forwards_to_iwx_and_deduplicates_wcl_event(self):
        fn = definition("AirportItlwm/AirportItlwmV2.cpp", "AirportItlwm::\nsetCOUNTRY_CODE")
        src = f"""
#define AIRPORT_WCL 1
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using IOReturn = int;
using OSObject = void;
enum {{
    kIOReturnSuccess = 0,
    kIOReturnBadArgument = -1,
    IEEE80211_EVT_COUNTRY_CODE_UPDATE = 3,
}};
struct apple80211_country_code_data {{
    uint32_t version;
    uint8_t cc[3];
}};

struct ItlIwx {{
    virtual ~ItlIwx() = default;
    std::vector<std::string> requested;
    bool requestHostRegulatoryCountry(const char *alpha2) {{
        requested.push_back(alpha2 ? std::string(alpha2) : std::string());
        return true;
    }}
}};
struct ItlIwm : ItlIwx {{}};
struct AirportItlwmSkywalkInterface {{
    unsigned countryEvents = 0;
    void handleWCLEvent(int code, void *) {{
        assert(code == IEEE80211_EVT_COUNTRY_CODE_UPDATE);
        ++countryEvents;
    }}
}};
#define OSDynamicCast(Type, ptr) dynamic_cast<Type *>(ptr)

struct AirportItlwm {{
    char geo_location_cc[3] = {{}};
    ItlIwx *fHalService = nullptr;
    AirportItlwmSkywalkInterface *fNetIf = nullptr;
    struct IwmAWDLStub {{ void noteCountryCode(const char *) {{}} }};
    IwmAWDLStub *iwmAWDLInterface = nullptr;
    IOReturn setCOUNTRY_CODE(OSObject *object, struct apple80211_country_code_data *data);
}};

{fn}

int main() {{
    ItlIwx iwx;
    AirportItlwmSkywalkInterface netIf;
    AirportItlwm ctl;
    ctl.fHalService = &iwx;
    ctl.fNetIf = &netIf;

    assert(ctl.setCOUNTRY_CODE(nullptr, nullptr) == kIOReturnBadArgument);

    apple80211_country_code_data cc = {{1, {{'X', '0', 0}}}};
    assert(ctl.setCOUNTRY_CODE(nullptr, &cc) == kIOReturnSuccess);
    assert(iwx.requested.empty() && netIf.countryEvents == 0 && ctl.geo_location_cc[0] == 0);

    cc = {{1, {{'x', '2', 0}}}};
    assert(ctl.setCOUNTRY_CODE(nullptr, &cc) == kIOReturnSuccess);
    assert(iwx.requested.empty() && netIf.countryEvents == 0);

    cc = {{1, {{'C', 'N', 0}}}};
    assert(ctl.setCOUNTRY_CODE(nullptr, &cc) == kIOReturnSuccess);
    assert(memcmp(ctl.geo_location_cc, "CN", 3) == 0);
    assert(iwx.requested.size() == 1 && iwx.requested[0] == "CN");
    assert(netIf.countryEvents == 1);

    // Repeat "CN" still forwards to HAL (epoch-gated 1-shot) without duplicate WCL event.
    assert(ctl.setCOUNTRY_CODE(nullptr, &cc) == kIOReturnSuccess);
    assert(iwx.requested.size() == 2 && iwx.requested[1] == "CN");
    assert(netIf.countryEvents == 1);
    return 0;
}}
"""
        self.compile_run(src)


if __name__ == "__main__":
    unittest.main()
