// SPDX-License-Identifier: GPL-3.0-only
// Experimental Bluetooth 4.2 Legacy LE Advertising translator (-btlelegacy42) for Intel BT 4.2
// controllers (e.g. 8087:0A2B on Intel Dual Band Wireless-AC 8260).
//
// Translates BT 5.0 Extended LE Advertising commands (0x2035..0x203D) into standard BT 4.2
// Legacy LE Advertising commands (0x2005, 0x2006, 0x2008, 0x2009, 0x200A) and rewrites a benign
// HCI_Read_BD_ADDR (0x1009) marker Command Complete into the exact Command Complete bluetoothd
// expects (including the 5-byte param response for 0x2036, 6-byte for 0x203A, 5-byte for 0x203B).
//
// Kernel-free C++17: unit-tested on host by tests/btleadv_legacy42.cpp.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace BTLEAdv {

enum : uint16_t {
    kOpLegacy42Reset              = 0x0c03,
    kOpLegacy42ReadLocalVersion   = 0x1001, // HCI_Read_Local_Version_Information (14-byte CC)
    kOpLegacy42ReadLocalCmds      = 0x1002, // HCI_Read_Local_Supported_Commands (70-byte CC)
    kOpLegacy42Marker             = 0x1009, // HCI_Read_BD_ADDR (returns 12-byte Command Complete)
    kOpLegacy42LeReadLocalFeats   = 0x2003, // HCI_LE_Read_Local_Supported_Features (14-byte CC)
    kOpLegacyRandomAddr           = 0x2005,
    kOpLegacyAdvParams        = 0x2006,
    kOpLegacyAdvData          = 0x2008,
    kOpLegacyScanRespData     = 0x2009,
    kOpLegacyAdvEnable        = 0x200a,
    kOpLegacyScanEnable       = 0x200c, // HCI_LE_Set_Scan_Enable (enable, filter_duplicates)
    kOpExtSetRandomAddr       = 0x2035,
    kOpExtSetAdvParams        = 0x2036,
    kOpExtSetAdvData          = 0x2037,
    kOpExtSetScanRespData     = 0x2038,
    kOpExtSetAdvEnable        = 0x2039,
    kOpExtReadMaxAdvDataLen   = 0x203a,
    kOpExtReadNumAdvSets      = 0x203b,
    kOpExtRemoveAdvSet        = 0x203c,
    kOpExtClearAdvSets        = 0x203d,
};

static const uint8_t kLegacy42MarkerCmd[3] = {
    uint8_t(kOpLegacy42Marker & 0xff),
    uint8_t(kOpLegacy42Marker >> 8),
    0x00,
};

// Same fixed workaround address IntelBTPatcher sends before legacy scan (BTLEAdvHci.hpp):
// never use it as an advertising address, or the Mac becomes permanently trackable.
static const uint8_t kLegacy42FixedPatcherAddr[6] = {0x94, 0x50, 0x64, 0xd0, 0x78, 0x6b};

inline bool isLegacy42FixedPatcherAddr(const uint8_t *addr) {
    return addr && memcmp(addr, kLegacy42FixedPatcherAddr, 6) == 0;
}

inline bool isExtAdvOpcode(uint16_t op) {
    return op >= kOpExtSetRandomAddr && op <= kOpExtClearAdvSets;
}

// Copies up to 31 bytes of BLE AD structures without splitting an AD element in half.
// Returns number of bytes written (0..31).
inline uint8_t fitLegacyAdData(const uint8_t *src, size_t srcLen, uint8_t *dst31) {
    memset(dst31, 0, 31);
    if (!src || srcLen == 0)
        return 0;
    if (srcLen <= 31) {
        memcpy(dst31, src, srcLen);
        return uint8_t(srcLen);
    }
    size_t pos = 0;
    size_t out = 0;
    while (pos < srcLen) {
        const uint8_t fieldLen = src[pos];
        if (fieldLen == 0)
            break;
        const size_t elemSize = 1 + size_t(fieldLen);
        if (pos + elemSize > srcLen)
            break;
        if (out + elemSize <= 31) {
            memcpy(dst31 + out, src + pos, elemSize);
            out += elemSize;
        }
        pos += elemSize;
    }
    return uint8_t(out);
}

// Priority score for choosing which virtual extended advertising set gets the single BT 4.2
// hardware advertiser: AirDrop (0x05) = 4 > Nearby Action (0x0F) = 3 > other Apple Continuity
// (e.g. Nearby Info 0x10) = 2 > any non-empty payload = 1 > empty enabled set = 0.
inline uint8_t scoreLegacyAdPayload(const uint8_t *data, uint8_t len, uint32_t *appleSubTypesOut = nullptr) {
    if (!data || len == 0)
        return 0;
    uint8_t best = 1;
    size_t pos = 0;
    while (pos < len) {
        const uint8_t fieldLen = data[pos];
        if (fieldLen == 0 || pos + 1 + fieldLen > len)
            break;
        // AD Type 0xFF = Manufacturer Specific Data, Company ID 0x004C (Apple Inc., little-endian).
        if (fieldLen >= 3 && data[pos + 1] == 0xff && data[pos + 2] == 0x4c && data[pos + 3] == 0x00) {
            if (best < 2)
                best = 2;
            const size_t elemEnd = pos + 1 + fieldLen;
            for (size_t sub = pos + 4; sub + 2 <= elemEnd;) {
                const uint8_t subType = data[sub];
                const uint8_t subLen = data[sub + 1];
                if (appleSubTypesOut && subType < 32)
                    *appleSubTypesOut |= (1U << subType);
                if (subType == 0x05) // Apple Continuity AirDrop TLV
                    best = 4;
                else if (subType == 0x0f && best < 3) // Apple Continuity Nearby Action TLV
                    best = 3;
                if (sub + 2 + subLen > elemEnd)
                    break;
                sub += 2 + subLen;
            }
        }
        pos += 1 + fieldLen;
    }
    return best;
}

// Maps BT 5.0 Advertising_Event_Properties bitmask to BT 4.2 Legacy Advertising_Type.
inline uint8_t mapExtPropsToLegacyAdvType(uint16_t props) {
    const bool connectable = (props & 0x0001) != 0;
    const bool scannable   = (props & 0x0002) != 0;
    const bool directed    = (props & 0x0004) != 0;
    const bool highDuty    = (props & 0x0008) != 0;
    if (connectable && directed)
        return highDuty ? 0x01 : 0x04; // ADV_DIRECT_IND high/low duty
    if (connectable)
        return 0x00; // ADV_IND
    if (scannable)
        return 0x02; // ADV_SCAN_IND
    return 0x03;     // ADV_NONCONN_IND (used by AirDrop / Apple Continuity)
}

inline uint16_t clampLegacyInterval(uint32_t raw24) {
    if (raw24 < 0x0020)
        return 0x0020; // 20 ms minimum for legacy ADV_IND
    if (raw24 > 0x4000)
        return 0x4000; // 10.24 s maximum
    return uint16_t(raw24);
}

struct Legacy42Set {
    bool enabled;
    bool hasParams;
    bool hasRandomAddr;
    bool hasAdvData;
    bool hasScanResp;
    uint16_t properties;
    uint16_t intervalMin;
    uint16_t intervalMax;
    uint8_t channelMap;
    uint8_t ownAddrType;
    uint8_t peerAddrType;
    uint8_t peerAddr[6];
    uint8_t filterPolicy;
    uint8_t randomAddr[6];
    uint8_t advData[31];
    uint8_t advDataLen;
    uint8_t scanResp[31];
    uint8_t scanRespLen;
    uint32_t enableOrder;
};

struct Legacy42Cmd {
    uint8_t bytes[35]; // max legacy adv command is 3 + 32 = 35 bytes (0x2008/0x2009)
    uint8_t length;
};

struct Legacy42Batch {
    static constexpr uint8_t kMaxCmds = 6;
    bool intercepted;
    uint16_t originalOpcode;
    uint8_t replyStatus;
    uint8_t replyExtra[2];
    uint8_t replyExtraLen; // 0 for standard 6-byte CC, 1 for 0x2036/0x203B, 2 for 0x203A
    Legacy42Cmd cmds[kMaxCmds];
    uint8_t cmdCount;

    bool push(const uint8_t *buf, uint8_t len) {
        if (cmdCount >= kMaxCmds || len == 0 || len > sizeof(cmds[0].bytes))
            return false;
        memcpy(cmds[cmdCount].bytes, buf, len);
        cmds[cmdCount].length = len;
        ++cmdCount;
        return true;
    }
};

struct Legacy42State {
    static constexpr uint8_t kMaxSets = 32;
    static constexpr uint8_t kReportedSets = 4;
    Legacy42Set sets[kMaxSets];
    uint8_t generalRandomAddr[6];
    bool hasGeneralRandomAddr;
    bool legacyAdvertising;
    int8_t activeHandle; // -1 if none
    uint8_t lastAdvertisedScore; // 0=empty, 1=generic, 2=Apple Continuity, 3=NearbyAction 0x0F, 4=AirDrop 0x05
    uint32_t orderCounter;
    uint32_t translatedCount;
    uint32_t advertisedCount;
    uint32_t airDropAdvCount;
    uint32_t appleSubTypesMask;
    uint32_t truncatedCount;

    void reset() {
        const uint32_t t = translatedCount;
        const uint32_t a = advertisedCount;
        const uint32_t ad = airDropAdvCount;
        const uint32_t st = appleSubTypesMask;
        const uint32_t tr = truncatedCount;
        memset(this, 0, sizeof(*this));
        activeHandle = -1;
        translatedCount = t;
        advertisedCount = a;
        airDropAdvCount = ad;
        appleSubTypesMask = st;
        truncatedCount = tr;
    }
};

inline void initLegacy42State(Legacy42State &s) {
    memset(&s, 0, sizeof(s));
    s.activeHandle = -1;
}

inline void emitLegacyDisable(Legacy42Batch &out) {
    const uint8_t cmd[4] = {
        uint8_t(kOpLegacyAdvEnable & 0xff), uint8_t(kOpLegacyAdvEnable >> 8), 1, 0x00
    };
    out.push(cmd, sizeof(cmd));
}

inline void emitLegacyEnable(Legacy42Batch &out) {
    const uint8_t cmd[4] = {
        uint8_t(kOpLegacyAdvEnable & 0xff), uint8_t(kOpLegacyAdvEnable >> 8), 1, 0x01
    };
    out.push(cmd, sizeof(cmd));
}

inline void emitLegacyRandomAddr(Legacy42Batch &out, const uint8_t addr[6]) {
    uint8_t cmd[9] = {
        uint8_t(kOpLegacyRandomAddr & 0xff), uint8_t(kOpLegacyRandomAddr >> 8), 6
    };
    memcpy(cmd + 3, addr, 6);
    out.push(cmd, sizeof(cmd));
}

inline void emitLegacyParams(Legacy42Batch &out, const Legacy42Set &set, bool useRandomAddr,
                             bool fastAirDrop = false) {
    uint8_t cmd[18] = {};
    cmd[0] = uint8_t(kOpLegacyAdvParams & 0xff);
    cmd[1] = uint8_t(kOpLegacyAdvParams >> 8);
    cmd[2] = 15;
    uint16_t minInt = set.hasParams ? set.intervalMin : 0x00a0;
    uint16_t maxInt = set.hasParams ? set.intervalMax : 0x00a0;
    const uint8_t advType = mapExtPropsToLegacyAdvType(set.hasParams ? set.properties : 0);
    // BT 4.2 Core Spec Vol 2 Part E §7.8.5: ADV_SCAN_IND (0x02) and ADV_NONCONN_IND (0x03)
    // require Advertising_Interval_Min >= 0x00A0 (100 ms); shorter BT 5.0 intervals fail with 0x12.
    if ((advType == 0x02 || advType == 0x03) && minInt < 0x00a0)
        minInt = 0x00a0;
    // Keep AirDrop (0x05) beacons responsive at 100 ms rather than 2000 ms so iPad/Samsung detect the Mac.
    if (fastAirDrop && advType == 0x03) {
        if (minInt > 0x00a0)
            minInt = 0x00a0;
        if (maxInt > 0x00a0)
            maxInt = 0x00a0;
    }
    if (maxInt < minInt)
        maxInt = minInt;
    cmd[3] = uint8_t(minInt & 0xff);
    cmd[4] = uint8_t(minInt >> 8);
    cmd[5] = uint8_t(maxInt & 0xff);
    cmd[6] = uint8_t(maxInt >> 8);
    cmd[7] = advType;
    // Map ownAddrType 2/3 (RPA) -> 1 (Random) when we have a random address, else 0 (Public).
    uint8_t ownType = set.hasParams ? set.ownAddrType : 1;
    if (ownType >= 2)
        ownType = useRandomAddr ? 1 : 0;
    if (ownType == 1 && !useRandomAddr)
        ownType = 0;
    cmd[8] = ownType;
    cmd[9] = set.hasParams ? (set.peerAddrType & 0x01) : 0;
    memcpy(cmd + 10, set.peerAddr, 6);
    cmd[16] = (set.hasParams && (set.channelMap & 0x07)) ? (set.channelMap & 0x07) : 0x07;
    cmd[17] = set.hasParams ? (set.filterPolicy & 0x03) : 0x00;
    out.push(cmd, sizeof(cmd));
}

inline void emitLegacyAdvData(Legacy42Batch &out, const Legacy42Set &set) {
    uint8_t cmd[35] = {};
    cmd[0] = uint8_t(kOpLegacyAdvData & 0xff);
    cmd[1] = uint8_t(kOpLegacyAdvData >> 8);
    cmd[2] = 32;
    cmd[3] = set.advDataLen;
    if (set.advDataLen > 0)
        memcpy(cmd + 4, set.advData, set.advDataLen);
    out.push(cmd, sizeof(cmd));
}

inline void emitLegacyScanResp(Legacy42Batch &out, const Legacy42Set &set) {
    uint8_t cmd[35] = {};
    cmd[0] = uint8_t(kOpLegacyScanRespData & 0xff);
    cmd[1] = uint8_t(kOpLegacyScanRespData >> 8);
    cmd[2] = 32;
    cmd[3] = set.scanRespLen;
    if (set.scanRespLen > 0)
        memcpy(cmd + 4, set.scanResp, set.scanRespLen);
    out.push(cmd, sizeof(cmd));
}

inline int8_t selectBestLegacySet(const Legacy42State &s) {
    int8_t bestHandle = -1;
    uint8_t bestScore = 0;
    uint32_t bestOrder = 0;
    for (uint8_t h = 0; h < Legacy42State::kMaxSets; ++h) {
        const Legacy42Set &set = s.sets[h];
        if (!set.enabled)
            continue;
        const uint8_t score = scoreLegacyAdPayload(set.advData, set.advDataLen);
        if (bestHandle < 0 || score > bestScore || (score == bestScore && set.enableOrder >= bestOrder)) {
            bestHandle = int8_t(h);
            bestScore = score;
            bestOrder = set.enableOrder;
        }
    }
    return bestHandle;
}

inline void syncActiveLegacyAdvertiser(Legacy42State &s, Legacy42Batch &out, bool forceReprogram) {
    const int8_t target = selectBestLegacySet(s);
    if (target < 0) {
        if (s.legacyAdvertising) {
            emitLegacyDisable(out);
            s.legacyAdvertising = false;
        }
        s.activeHandle = -1;
        return;
    }
    if (!forceReprogram && s.legacyAdvertising && s.activeHandle == target)
        return;

    const Legacy42Set &set = s.sets[target];
    // Always send LE_Set_Advertising_Enable(0) before LE_Set_Advertising_Parameters (0x2006)
    // so Intel BT 4.2 (8087:0A2B) never returns 0x0C (Command Disallowed) if state drifted.
    emitLegacyDisable(out);

    const uint8_t score = scoreLegacyAdPayload(set.advData, set.advDataLen);
    const uint8_t *chosenAddr = set.hasRandomAddr ? set.randomAddr :
                                (s.hasGeneralRandomAddr ? s.generalRandomAddr : nullptr);
    if (chosenAddr)
        emitLegacyRandomAddr(out, chosenAddr);
    emitLegacyParams(out, set, chosenAddr != nullptr, score == 4);
    if (set.hasAdvData)
        emitLegacyAdvData(out, set);
    const uint8_t advType = mapExtPropsToLegacyAdvType(set.hasParams ? set.properties : 0);
    if (set.hasScanResp && (advType == 0x00 || advType == 0x02))
        emitLegacyScanResp(out, set);
    emitLegacyEnable(out);

    s.legacyAdvertising = true;
    s.activeHandle = target;
    s.lastAdvertisedScore = score;
    ++s.advertisedCount;
    if (score == 4)
        ++s.airDropAdvCount;
}

// Processes one outgoing HCI command. If intercepted is true, the caller must send out.cmds[0..cmdCount-1]
// via sendExtra and substitute kLegacy42MarkerCmd for the original request so its Command Complete is rewritten.
inline Legacy42Batch processLegacy42Command(Legacy42State &s, const uint8_t *hci, size_t len) {
    Legacy42Batch out {};
    if (!hci || len < 3)
        return out;
    const uint16_t op = uint16_t(hci[0] | (hci[1] << 8));
    const size_t plen = hci[2];

    if (op == kOpLegacy42Reset) {
        s.reset();
        return out;
    }
    if (op == kOpLegacyRandomAddr && len >= 9 && plen == 6) {
        if (!isLegacy42FixedPatcherAddr(hci + 3)) {
            memcpy(s.generalRandomAddr, hci + 3, 6);
            s.hasGeneralRandomAddr = true;
        }
        return out;
    }
    if (op == kOpLegacyAdvEnable && len >= 4 && plen == 1) {
        s.legacyAdvertising = (hci[3] != 0);
        return out;
    }
    if (!isExtAdvOpcode(op))
        return out;

    out.intercepted = true;
    out.originalOpcode = op;
    out.replyStatus = 0x00;
    ++s.translatedCount;

    if (len < 3 + plen) {
        out.replyStatus = 0x12; // Invalid HCI Command Parameters
        if (op == kOpExtSetAdvParams) {
            out.replyExtra[0] = 0x00;
            out.replyExtraLen = 1;
        }
        return out;
    }
    const uint8_t *p = hci + 3;

    switch (op) {
    case kOpExtReadMaxAdvDataLen:
        // Report 31 bytes (BT 4.2 legacy advertising data limit) so bluetoothd keeps payloads within 31 bytes.
        out.replyExtra[0] = 31;
        out.replyExtra[1] = 0;
        out.replyExtraLen = 2;
        return out;

    case kOpExtReadNumAdvSets:
        out.replyExtra[0] = Legacy42State::kReportedSets;
        out.replyExtraLen = 1;
        return out;

    case kOpExtSetRandomAddr:
        if (plen < 7 || p[0] >= Legacy42State::kMaxSets) {
            out.replyStatus = 0x12;
            return out;
        }
        {
            const uint8_t h = p[0];
            if (!isLegacy42FixedPatcherAddr(p + 1)) {
                memcpy(s.sets[h].randomAddr, p + 1, 6);
                s.sets[h].hasRandomAddr = true;
                if (s.legacyAdvertising && s.activeHandle == int8_t(h))
                    syncActiveLegacyAdvertiser(s, out, true);
            }
        }
        return out;

    case kOpExtSetAdvParams:
        out.replyExtra[0] = 0x00; // Selected_TX_Power = 0 dBm
        out.replyExtraLen = 1;
        if (plen < 25 || p[0] >= Legacy42State::kMaxSets) {
            out.replyStatus = 0x12;
            return out;
        }
        {
            const uint8_t h = p[0];
            Legacy42Set &set = s.sets[h];
            set.hasParams = true;
            set.properties = uint16_t(p[1] | (p[2] << 8));
            const uint32_t rawMin = uint32_t(p[3]) | (uint32_t(p[4]) << 8) | (uint32_t(p[5]) << 16);
            const uint32_t rawMax = uint32_t(p[6]) | (uint32_t(p[7]) << 8) | (uint32_t(p[8]) << 16);
            set.intervalMin = clampLegacyInterval(rawMin);
            set.intervalMax = clampLegacyInterval(rawMax);
            if (set.intervalMax < set.intervalMin)
                set.intervalMax = set.intervalMin;
            set.channelMap = p[9];
            set.ownAddrType = p[10];
            set.peerAddrType = p[11];
            memcpy(set.peerAddr, p + 12, 6);
            set.filterPolicy = p[18];
            if (s.legacyAdvertising && s.activeHandle == int8_t(h))
                syncActiveLegacyAdvertiser(s, out, true);
        }
        return out;

    case kOpExtSetAdvData:
        if (plen < 4 || p[0] >= Legacy42State::kMaxSets) {
            out.replyStatus = 0x12;
            return out;
        }
        {
            const uint8_t h = p[0];
            const uint8_t operation = p[1];
            const uint8_t dataLen = p[3];
            if (size_t(4) + dataLen > plen) {
                out.replyStatus = 0x12;
                return out;
            }
            Legacy42Set &set = s.sets[h];
            // Operations 0x03 (Complete) and 0x01 (First fragment) replace stored legacy data.
            if (operation == 0x03 || operation == 0x01) {
                if (dataLen > 31)
                    ++s.truncatedCount;
                set.advDataLen = fitLegacyAdData(p + 4, dataLen, set.advData);
                set.hasAdvData = true;
                (void)scoreLegacyAdPayload(set.advData, set.advDataLen, &s.appleSubTypesMask);
                if (set.enabled) {
                    const bool wasActive = s.legacyAdvertising && s.activeHandle == int8_t(h);
                    syncActiveLegacyAdvertiser(s, out, false);
                    if (wasActive && s.legacyAdvertising && s.activeHandle == int8_t(h)) {
                        s.lastAdvertisedScore = scoreLegacyAdPayload(set.advData, set.advDataLen);
                        if (s.lastAdvertisedScore == 4)
                            ++s.airDropAdvCount;
                        emitLegacyAdvData(out, set);
                    }
                }
            }
        }
        return out;

    case kOpExtSetScanRespData:
        if (plen < 4 || p[0] >= Legacy42State::kMaxSets) {
            out.replyStatus = 0x12;
            return out;
        }
        {
            const uint8_t h = p[0];
            const uint8_t operation = p[1];
            const uint8_t dataLen = p[3];
            if (size_t(4) + dataLen > plen) {
                out.replyStatus = 0x12;
                return out;
            }
            Legacy42Set &set = s.sets[h];
            if (operation == 0x03 || operation == 0x01) {
                if (dataLen > 31)
                    ++s.truncatedCount;
                set.scanRespLen = fitLegacyAdData(p + 4, dataLen, set.scanResp);
                set.hasScanResp = true;
                if (s.legacyAdvertising && s.activeHandle == int8_t(h)) {
                    const uint8_t advType = mapExtPropsToLegacyAdvType(set.hasParams ? set.properties : 0);
                    if (advType == 0x00 || advType == 0x02)
                        emitLegacyScanResp(out, set);
                }
            }
        }
        return out;

    case kOpExtSetAdvEnable:
        if (plen < 2) {
            out.replyStatus = 0x12;
            return out;
        }
        {
            const bool enable = p[0] != 0;
            const uint8_t numSets = p[1];
            if (size_t(2) + size_t(numSets) * 4 > plen) {
                out.replyStatus = 0x12;
                return out;
            }
            if (!enable && numSets == 0) {
                for (uint8_t h = 0; h < Legacy42State::kMaxSets; ++h)
                    s.sets[h].enabled = false;
                syncActiveLegacyAdvertiser(s, out, false);
                return out;
            }
            bool touchedActive = false;
            for (uint8_t i = 0; i < numSets; ++i) {
                const uint8_t h = p[2 + 4 * i];
                if (h >= Legacy42State::kMaxSets)
                    continue;
                s.sets[h].enabled = enable;
                if (enable)
                    s.sets[h].enableOrder = ++s.orderCounter;
                if (int8_t(h) == s.activeHandle)
                    touchedActive = true;
            }
            syncActiveLegacyAdvertiser(s, out, enable && touchedActive);
        }
        return out;

    case kOpExtRemoveAdvSet:
        if (plen < 1 || p[0] >= Legacy42State::kMaxSets) {
            out.replyStatus = 0x12;
            return out;
        }
        {
            const uint8_t h = p[0];
            memset(&s.sets[h], 0, sizeof(s.sets[h]));
            if (s.activeHandle == int8_t(h))
                syncActiveLegacyAdvertiser(s, out, true);
        }
        return out;

    case kOpExtClearAdvSets:
        memset(s.sets, 0, sizeof(s.sets));
        syncActiveLegacyAdvertiser(s, out, false);
        return out;

    default:
        return out;
    }
}

struct Legacy42MarkerEntry {
    uint16_t originalOpcode;
    uint8_t status;
    uint8_t extra[2];
    uint8_t extraLen;
};

struct Legacy42MarkerQueue {
    static constexpr uint8_t kCap = 24;
    Legacy42MarkerEntry entries[kCap];
    uint8_t head;
    uint8_t count;
    uint32_t generation;
};

struct Legacy42MarkerSlot {
    int index;
    uint32_t generation;
};

inline Legacy42MarkerSlot pushLegacy42Marker(Legacy42MarkerQueue &q, const Legacy42Batch &b) {
    if (q.count >= Legacy42MarkerQueue::kCap)
        return {-1, q.generation};
    const int idx = (q.head + q.count) % Legacy42MarkerQueue::kCap;
    Legacy42MarkerEntry &e = q.entries[idx];
    e.originalOpcode = b.originalOpcode;
    e.status = b.replyStatus;
    e.extra[0] = b.replyExtra[0];
    e.extra[1] = b.replyExtra[1];
    e.extraLen = b.replyExtraLen;
    ++q.count;
    return {idx, q.generation};
}

inline void dropLegacy42Marker(Legacy42MarkerQueue &q, Legacy42MarkerSlot slot) {
    if (slot.index < 0 || slot.generation != q.generation || !q.count)
        return;
    if ((q.head + q.count - 1) % Legacy42MarkerQueue::kCap == slot.index)
        --q.count;
}

inline void clearLegacy42Markers(Legacy42MarkerQueue &q) {
    q.head = 0;
    q.count = 0;
    ++q.generation;
}

// Rewrites a Command Complete (0x0E) of kOpLegacy42Marker (0x1009) into the expected Command Complete
// for the oldest queued extended advertising opcode. Requires eventCap >= 8 so 0x203A (8 bytes) fits.
inline size_t rewriteLegacy42Marker(Legacy42MarkerQueue &q, uint8_t *event, size_t length,
                                    size_t eventCap, bool *matched = nullptr) {
    if (matched)
        *matched = false;
    if (!q.count || !event || length < 6 || eventCap < 8 || event[0] != 0x0e || event[1] < 4)
        return length;
    if (uint16_t(event[3] | (event[4] << 8)) != kOpLegacy42Marker)
        return length;

    const Legacy42MarkerEntry e = q.entries[q.head];
    q.head = uint8_t((q.head + 1) % Legacy42MarkerQueue::kCap);
    --q.count;

    const uint8_t extraLen = e.extraLen <= 2 ? e.extraLen : 0;
    event[1] = uint8_t(4 + extraLen);
    event[3] = uint8_t(e.originalOpcode & 0xff);
    event[4] = uint8_t(e.originalOpcode >> 8);
    event[5] = e.status;
    for (uint8_t i = 0; i < extraLen; ++i)
        event[6 + i] = e.extra[i];

    if (matched)
        *matched = true;
    return size_t(6 + extraLen);
}

// Spoofs ONLY the BT 5.0 Extended Advertising capability bits on BT 4.2 controllers (e.g. Intel 8087:0A2B)
// so bluetoothd issues 0x2035..0x203D into processLegacy42Command() while keeping legacy scan/connect:
//   - 0x2003 (LE Read Local Supported Features): bit 12 (event[7] |= 0x10) = LE Extended Advertising
//   - 0x1002 (Read Local Supported Commands): octet 36 bits 1..7 (0x2035..0x203B) & octet 37 bits 0..1 (0x203C..0x203D)
//   - 0x1001 (Read Local Version Information): bump HCI/LMP version from 4.2 (0x08) to 5.0 (0x09)
inline bool patchLegacy42Capabilities(uint8_t *event, size_t length, uint32_t *patchedBit = nullptr) {
    if (patchedBit)
        *patchedBit = 0;
    if (!event || length < 14 || event[0] != 0x0e || event[1] < 12 || event[5] != 0x00)
        return false;
    const uint16_t op = uint16_t(event[3] | (event[4] << 8));
    if (op == kOpLegacy42LeReadLocalFeats) {
        if ((event[7] & 0x10) == 0) {
            event[7] |= 0x10;
            if (patchedBit)
                *patchedBit = 1;
            return true;
        }
        return false;
    }
    if (op == kOpLegacy42ReadLocalCmds) {
        if (length < 44 || event[1] < 42)
            return false;
        const uint8_t prev36 = event[42];
        const uint8_t prev37 = event[43];
        event[42] |= 0xfe; // 0x2035..0x203B
        event[43] |= 0x03; // 0x203C..0x203D
        if (event[42] != prev36 || event[43] != prev37) {
            if (patchedBit)
                *patchedBit = 2;
            return true;
        }
        return false;
    }
    if (op == kOpLegacy42ReadLocalVersion) {
        if (event[6] < 0x09 || event[9] < 0x09) {
            if (event[6] < 0x09)
                event[6] = 0x09;
            if (event[9] < 0x09)
                event[9] = 0x09;
            if (patchedBit)
                *patchedBit = 4;
            return true;
        }
        return false;
    }
    return false;
}

// Observes controller Command Complete events for our translated BT 4.2 legacy advertising commands
// (0x2005, 0x2006, 0x2008, 0x2009, 0x200A) so diagnostics confirm real hardware acceptance vs HCI errors.
inline bool legacy42HciCompletionCheck(const uint8_t *event, size_t length,
                                       uint32_t *errCodeOut = nullptr, bool *enableOkOut = nullptr) {
    if (errCodeOut)
        *errCodeOut = 0;
    if (enableOkOut)
        *enableOkOut = false;
    if (!event || length < 6 || event[0] != 0x0e || event[1] < 4)
        return false;
    const uint16_t op = uint16_t(event[3] | (event[4] << 8));
    const bool isLegacyAdvOp = (op == kOpLegacyRandomAddr || op == kOpLegacyAdvParams ||
                                op == kOpLegacyAdvData || op == kOpLegacyScanRespData ||
                                op == kOpLegacyAdvEnable);
    if (!isLegacyAdvOp)
        return false;
    const uint8_t status = event[5];
    if (status != 0x00) {
        if (errCodeOut)
            *errCodeOut = (uint32_t(op) << 8) | status;
        return true;
    }
    if (op == kOpLegacyAdvEnable) {
        if (enableOkOut)
            *enableOkOut = true;
        return true;
    }
    return false;
}

// Intel BT 4.2 hardware duplicate filtering filters by MAC only (ignoring payload changes),
// dropping AirDrop (0x05) beacons after NearbyInfo (0x10) from the same iPad/iPhone RPA.
inline bool clearLegacyScanDupFilter(const uint8_t *hci, size_t len, uint8_t out5[5]) {
    if (!hci || !out5 || len < 5)
        return false;
    const uint16_t op = uint16_t(hci[0] | (hci[1] << 8));
    if (op != kOpLegacyScanEnable || hci[2] != 2 || hci[3] != 0x01 || hci[4] == 0x00)
        return false;
    memcpy(out5, hci, 5);
    out5[4] = 0x00; // Filter_Duplicates = Disabled
    return true;
}

} // namespace BTLEAdv
