#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>
#include <initguid.h>
#include <fwpmu.h>
#include <stdlib.h>
#include <string.h>
#include "oc_windows_platform.h"

/* Dynamic WFP objects are automatically removed when the engine session closes. */
int oc_win_route_guard_open(uint64_t luid, const char *cidrs, oc_win_route_guard_handle *out_handle) {
    if (!cidrs || !out_handle) return OC_WIN_ERR_INVALID;
    *out_handle = NULL;
    NET_LUID interface_luid;
    interface_luid.Value = luid;
    NET_IFINDEX interface_index;
    if (ConvertInterfaceLuidToIndex(&interface_luid, &interface_index) != NO_ERROR) return OC_WIN_ERR_NOT_FOUND;
    FWPM_SESSION0 session = {0};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"Tunvireo VPN server routes";
    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine);
    if (status != ERROR_SUCCESS) return OC_WIN_ERR_OS;
    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        return OC_WIN_ERR_OS;
    }
    FWPM_SUBLAYER0 sublayer = {0};
    if (FAILED(CoCreateGuid(&sublayer.subLayerKey))) goto fail;
    sublayer.displayData.name = L"Tunvireo VPN server route protection";
    sublayer.weight = 0x7fff;
    if (FwpmSubLayerAdd0(engine, &sublayer, NULL) != ERROR_SUCCESS) goto fail;

    char *copy = _strdup(cidrs);
    if (!copy) goto fail;
    char *context = NULL;
    unsigned count = 0;
    for (char *cidr = strtok_s(copy, ",", &context); cidr; cidr = strtok_s(NULL, ",", &context)) {
        char *slash = strchr(cidr, '/');
        if (!slash || ++count > 256) { free(copy); goto fail; }
        *slash = '\0';
        char *end = NULL;
        long length = strtol(slash + 1, &end, 10);
        int v6 = strchr(cidr, ':') != NULL;
        if (!end || *end || length <= 0 || length > (v6 ? 128 : 32)) { free(copy); goto fail; }
        FWP_V4_ADDR_AND_MASK v4_mask = {0};
        FWP_V6_ADDR_AND_MASK v6_mask = {0};
        FWPM_FILTER_CONDITION0 conditions[2] = {0};
        conditions[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        if (v6) {
            if (InetPtonA(AF_INET6, cidr, v6_mask.addr) != 1) { free(copy); goto fail; }
            v6_mask.prefixLength = (UINT8)length;
            conditions[0].conditionValue.type = FWP_V6_ADDR_MASK;
            conditions[0].conditionValue.v6AddrMask = &v6_mask;
        } else {
            IN_ADDR addr;
            if (InetPtonA(AF_INET, cidr, &addr) != 1) { free(copy); goto fail; }
            v4_mask.addr = ntohl(addr.S_un.S_addr);
            v4_mask.mask = 0xffffffffu << (32 - length);
            conditions[0].conditionValue.type = FWP_V4_ADDR_MASK;
            conditions[0].conditionValue.v4AddrMask = &v4_mask;
        }
        conditions[1].fieldKey = FWPM_CONDITION_INTERFACE_INDEX;
        conditions[1].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[1].conditionValue.type = FWP_UINT32;
        conditions[1].conditionValue.uint32 = interface_index;

        FWPM_FILTER0 filter = {0};
        filter.displayData.name = L"Block server traffic on other interfaces";
        filter.layerKey = v6 ? FWPM_LAYER_OUTBOUND_IPPACKET_V6 : FWPM_LAYER_OUTBOUND_IPPACKET_V4;
        filter.subLayerKey = sublayer.subLayerKey;
        filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = 2;
        filter.filterCondition = conditions;
        filter.action.type = FWP_ACTION_BLOCK;
        if (FwpmFilterAdd0(engine, &filter, NULL, NULL) != ERROR_SUCCESS) { free(copy); goto fail; }
    }
    free(copy);
    if (count == 0 || FwpmTransactionCommit0(engine) != ERROR_SUCCESS) goto fail;
    *out_handle = engine;
    return OC_WIN_OK;
fail:
    FwpmTransactionAbort0(engine);
    FwpmEngineClose0(engine);
    return OC_WIN_ERR_OS;
}

void oc_win_route_guard_close(oc_win_route_guard_handle handle) {
    if (handle) FwpmEngineClose0((HANDLE)handle);
}
#endif
