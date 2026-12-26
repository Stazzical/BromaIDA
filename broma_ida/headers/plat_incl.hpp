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

using BOOL      = int;
using WPARAM    = UINT_PTR;
using LPARAM    = LONG_PTR;
using LRESULT   = LONG_PTR;

using WORD      = unsigned short;
using DWORD     = unsigned long;
using LONG      = long;

#if BROMAIDA_IS_64BIT
using ULONG_PTR = unsigned long long;
#else
using ULONG_PTR = unsigned long;
#endif

using HINSTANCE = struct HINSTANCE__*;
using HACCEL    = struct HACCEL__*;
using HMONITOR  = struct HMONITOR__*;

union LARGE_INTEGER
{
    struct
    {
        DWORD LowPart;
        LONG HighPart;
    };
    struct
    {
        DWORD LowPart;
        LONG HighPart;
    } u;
    long long QuadPart;
};

struct MOUSEINPUT
{
    LONG dx;
    LONG dy;
    DWORD mouseData;
    DWORD dwFlags;
    DWORD time;
    ULONG_PTR dwExtraInfo;
};

struct KEYBDINPUT
{
    WORD wVk;
    WORD wScan;
    DWORD dwFlags;
    DWORD time;
    ULONG_PTR dwExtraInfo;
};

struct HARDWAREINPUT
{
    DWORD uMsg;
    WORD wParamL;
    WORD wParamH;
};

struct INPUT
{
    DWORD type;
    union
    {
        MOUSEINPUT mi;
        KEYBDINPUT ki;
        HARDWAREINPUT hi;
    };
};

using UINT = unsigned int;
using LPCWSTR = const wchar_t*;

using HWND = void*;

using GLFWmonitor = struct GLFWmonitor;
using GLFWwindow = struct GLFWwindow;
#endif // BROMAIDA_PLATFORM_WINDOWS
