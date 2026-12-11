#include <windows.h>
#include <cstdio>

namespace {

    constexpr wchar_t DevicePath[] = L"\\\\.\\HvServiceDevice";
    constexpr DWORD CommitSecFwSvn = 0x223FEC;
    constexpr DWORD UpdateSecFw = 0x223FF1;

    struct FirmwareHeader {
        BYTE mode;
        BYTE reserved[3];
        ULONG metadata;
        ULONG transferUnit;
        ULONG payloadLength;
    };
    static_assert(sizeof(FirmwareHeader) == 16);

    const char* StatusName(DWORD status) {
        switch (status) {
        case ERROR_SUCCESS:             return "SUCCESS";
        case ERROR_ACCESS_DENIED:       return "ACCESS_DENIED";
        case ERROR_INSUFFICIENT_BUFFER: return "INSUFFICIENT_BUFFER";
        case ERROR_INVALID_PARAMETER:   return "INVALID_PARAMETER";
        case 0xC0350002:               return "HV_INVALID_HYPERCALL_CODE";
        case 0xC0350003:               return "HV_INVALID_HYPERCALL_INPUT";
        case 0xC0350005:               return "HV_INVALID_PARAMETER";
        case 0xC0350071:               return "HV_OPERATION_FAILED";
        case 0xC0350072:               return "HV_NOT_ALLOWED_WITH_NESTED_VIRT_ACTIVE";
        default:                       return "UNRECOGNIZED";
        }
    }

    void PrintToken() {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            std::printf("Token: unavailable (0x%08lX)\n", GetLastError());
            return;
        }

        TOKEN_ELEVATION elevation{};
        TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
        DWORD size = 0;
        BOOL hasElevation = GetTokenInformation(token, TokenElevation,
            &elevation, sizeof(elevation), &size);
        BOOL hasType = GetTokenInformation(token, TokenElevationType,
            &type, sizeof(type), &size);

        const char* typeName = "Unknown";
        if (hasType) {
            switch (type) {
            case TokenElevationTypeFull:    typeName = "Full"; break;
            case TokenElevationTypeLimited: typeName = "Limited (UAC-filtered)"; break;
            case TokenElevationTypeDefault: typeName = "Default"; break;
            default: break;
            }
        }

        std::printf("Token: elevated=%s, type=%s\n",
            hasElevation ? (elevation.TokenIsElevated ? "yes" : "no") : "unknown",
            typeName);
        CloseHandle(token);
    }

    void Probe(HANDLE device, const char* name, DWORD ioctl,
        void* input, DWORD inputSize, void* output, DWORD outputSize) {
        DWORD returned = 0;
        SetLastError(ERROR_SUCCESS);
        BOOL ok = DeviceIoControl(device, ioctl, input, inputSize,
            output, outputSize, &returned, nullptr);
        DWORD status = ok ? ERROR_SUCCESS : GetLastError();

        std::printf("%-20s IOCTL=0x%06lX  ok=%d  status=0x%08lX (%s)  bytes=%lu\n",
            name, static_cast<unsigned long>(ioctl), ok ? 1 : 0,
            static_cast<unsigned long>(status), StatusName(status),
            static_cast<unsigned long>(returned));
    }

} // namespace

int main() {
    std::puts("HvService firmware IOCTL diagnostic");
    PrintToken();

    HANDLE device = CreateFileW(DevicePath, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    if (device == INVALID_HANDLE_VALUE) {
        DWORD status = GetLastError();
        std::printf("Device open failed: 0x%08lX (%s)\n",
            static_cast<unsigned long>(status), StatusName(status));
        return 1;
    }

    std::puts("Handle: GENERIC_READ");

    Probe(device, "Commit SVN", CommitSecFwSvn, nullptr, 0, nullptr, 0);

    BYTE payload = 0xAA;
    for (BYTE mode = 0; mode <= 1; ++mode) {
        FirmwareHeader header{};
        header.mode = mode;
        header.transferUnit = 1;
        header.payloadLength = sizeof(payload);

        Probe(device, mode ? "Update mode 1" : "Update mode 0",
            UpdateSecFw, &header, sizeof(header),
            &payload, sizeof(payload));
    }

    CloseHandle(device);
    return 0;
}
