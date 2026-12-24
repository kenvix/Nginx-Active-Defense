#include <ngx_config.h>

// The bundled Nginx sources use GCC diagnostics and unused annotations.
#pragma warning(disable: 4068 4505)
#define __attribute__(x)
#include "socks_impl.c"
