#if defined(BROMAIDA_PLATFORM_WINDOWS) || defined(CLANGD_INTELLISENSE)
struct XINPUT_GAMEPAD
{
    unsigned short wButtons;
    unsigned char bLeftTrigger;
    unsigned char bRightTrigger;
    short sThumbLX;
    short sThumbLY;
    short sThumbRX;
    short sThumbRY;
};

struct XINPUT_STATE
{
    unsigned long dwPacketNumber;
    XINPUT_GAMEPAD Gamepad;
};

// Windows SDK types
// we don't have stdint.h right now for more authentic type names
#if BROMAIDA_IS_64BIT
using UINT_PTR = unsigned long long;
using LONG_PTR = long long;
#else
using UINT_PTR = unsigned int;
using LONG_PTR = long;
#endif // BROMAIDA_IS_64BIT

using BOOL    = int;
using WPARAM  = UINT_PTR;
using LPARAM  = LONG_PTR;
using LRESULT = LONG_PTR;

using UINT = unsigned int;
using LPCWSTR = const wchar_t*;

using HWND = void*;

using GLFWmonitor = struct GLFWmonitor;
using GLFWwindow = struct GLFWwindow;
#endif // BROMAIDA_PLATFORM_WINDOWS
