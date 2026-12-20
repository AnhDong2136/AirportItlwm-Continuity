"""Replay the 24H32 wake and infrastructure AirPlay schedules with no VI/VO traffic."""
import unittest

from test_awdl_preview112 import _tick_harness
from test_offline import definition
import test_regressions as support


class InfraPriorityTests(unittest.TestCase):
    compile_run = support.Regressions.compile_run

    def test_wake_airplay_and_direct_peer(self):
        source = _tick_harness(r"""
int main() {
    AirportItlwmAWDLInterface i;
    auto &st = i.device.awdlRadio;
    st.listener = st.binding = true;
    i.device.com.ns_nstate = IEEE80211_S_RUN;
    st.infraChannel = 11;
    auto &rt = AirportWCL::splitScanBurstFor(i.controller.fNetIf).realtime;
    const uint8_t fast[] = {149,149,149,149,149,149,11,11,6,149,149,149,149,149,11,11};
    const uint8_t priority[] = {11,11,149,0,0,0,0,11,6,11,149,11,0,0,0,11};
    static_assert(sizeof(i.sync.channels) == 16, "16 channel slots");
    memcpy(i.sync.channels, fast, sizeof(fast));
    i.sequenceConfigured = true;
    const uint64_t start = clockUS;
    rt.noteLinkUp(clockUS);
    auto step = [&](uint64_t us) {
        clockUS += us;
        i.refreshInfraPriority();
        st.updateInfraRealtime(clockUS, 0);
        i.tick();
    };

    step(0);
    assert(st.infraLinkSetup && st.infraRealtimeActive && !st.nativeInfraPriority);
    assert(!i.device.lastPolicy.unbindIdle);
    unsigned unbound = 0;
    for (int n = 0; n < 600; ++n) {
        step(10000);
        if (i.device.lastPolicy.unbindIdle) ++unbound;
    }
    assert(unbound > 400);
    assert(polls == 25);
    // An unassociated discovery plan has four holes, but no home-channel slots.
    for (auto &ch : i.sync.channels) if (ch == 11) ch = 0;
    step(10000);
    assert(!i.device.lastPolicy.unbindIdle);
    memcpy(i.sync.channels, fast, sizeof(fast));
    step(1990000);
    assert(clockUS == start + 8000000 && !rt.isActive(clockUS));
    assert(!st.infraRealtimeActive && !i.device.lastPolicy.unbindIdle);

    memcpy(i.sync.channels, priority, sizeof(priority));
    required = true;
    step(250000);
    assert(!st.infraLinkSetup && st.nativeInfraPriority && rt.sample(0, clockUS));
    unbound = 0;
    for (int n = 0; n < 600; ++n) {
        step(10000);
        if (i.device.lastPolicy.unbindIdle) ++unbound;
    }
    assert(unbound > 400);
    st.realtimeSessionMask = 1U << 4;
    step(500);
    assert(!i.device.lastPolicy.unbindIdle);
    st.realtimeSessionMask = 0;
    // A reset can leave AirPlay active while the infrastructure channel changes.
    rt.reset();
    st.clearInfraRealtime();
    st.infraChannel = 36;
    for (auto &ch : i.sync.channels) if (ch == 11) ch = 36;
    step(1000);
    assert(st.nativeInfraPriority && st.infraRealtimeActive);
    assert(rt.sample(0, clockUS));
    required = false;
    step(250000);
    assert(!st.infraRealtimeActive && !rt.sample(0, clockUS));

    // A missing native manager must not carry a stale priority into a new link.
    required = true;
    i.haveManager = false;
    step(250000);
    assert(!st.nativeInfraPriority);
    i.haveManager = true;
    step(250000);
    assert(st.nativeInfraPriority);
    st.clearInfraRealtime();
    assert(!st.nativeInfraPriority && !st.infraLinkSetup && !st.infraRealtimeActive);
    rt.reset();
    assert(!rt.isActive(clockUS));
    i.drain();
    assert(!allocations);
}
""", extra_defs=("refreshInfraPriority",))
        accessor = definition("AirportItlwm/WCL/WCL.cpp", "AirportWCL::infraRealtimeFor")
        source = source.replace("struct Controller {", """
#include "AirportItlwm/WCL/WCL.hpp"
""" + accessor + """
#define OSDynamicCast(type, value) static_cast<type *>(value)
using AirportItlwm = struct Controller;
struct Controller {
    void *fNetIf = this;
""").replace("void tick();", "void tick(); void refreshInfraPriority();")
        source = source.replace("void AirportItlwmAWDLInterface::refreshInfraPriority()", """
static uint64_t mach_absolute_time() { return clockUS * 1000; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t; }
static bool required = false;
static unsigned polls = 0;
extern "C" bool AirportAWDLNativeInfraPriorityRequired(void *) { ++polls; return required; }
void AirportItlwmAWDLInterface::refreshInfraPriority()""")
        self.compile_run(source)


if __name__ == "__main__":
    unittest.main()
