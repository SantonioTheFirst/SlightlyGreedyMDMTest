#ifndef MEMORY_UTILS_CONF_H
#define MEMORY_UTILS_CONF_H

/* Define this to enable memory tracking */
//#define MEMORY_TRACKER_ENABLED

#if defined(MEMORY_TRACKER_ENABLED) && !defined(_DEBUG)
#error "Memory Tracker enabled in production code!"
#endif

#endif

