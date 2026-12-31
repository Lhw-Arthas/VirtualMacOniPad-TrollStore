#pragma once

// Darwin features used by libplist, libimobiledevice-glue and usbmuxd.
#define HAVE_CLOCK_GETTIME 1
#define HAVE_LOCALTIME_R 1
#define HAVE_GMTIME_R 1
#define HAVE_TIMEGM 1
#define HAVE_STRNDUP 1
#define HAVE_MEMMEM 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_PTHREAD 1
#define HAVE_FVISIBILITY 1
#define PACKAGE_VERSION "2.8.0-henge"
