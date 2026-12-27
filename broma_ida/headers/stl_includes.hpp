#if BROMAIDA_IS_PLATFORM_ANDROID
#include <stdarg.h>
#else
using va_list = char*;
#endif

#include <cstddef> // IWYU pragma: keep
#include <cstdlib> // IWYU pragma: keep
#include <array> // IWYU pragma: keep
#include <utility> // IWYU pragma: keep
#include <tuple> // IWYU pragma: keep
#include <vector> // IWYU pragma: keep
#include <map> // IWYU pragma: keep
#include <unordered_map> // IWYU pragma: keep
#include <set> // IWYU pragma: keep
#include <unordered_set> // IWYU pragma: keep
#include <string> // IWYU pragma: keep
#include <list> // IWYU pragma: keep
#include <mutex> // IWYU pragma: keep
#include <atomic> // IWYU pragma: keep
