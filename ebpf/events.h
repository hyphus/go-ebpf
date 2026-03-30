#ifndef __EVENTS_H__
#define __EVENTS_H__

#define MAX_PATH 256

struct image_event_t {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u8  event_type;
    char  comm[16];
    char  filename[MAX_PATH];
};

struct bind_event_t {
    __u32 pid;
    __u32 uid;
    __u16 port;
    __u16 family;
    char  comm[16];
    __u8  addr4[4];
    __u8  addr6[16];
};

#endif