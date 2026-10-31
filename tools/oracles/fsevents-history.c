// The FSEvents history as Apple's API replays it, to check `cdexp fsevents` against: one line per event,
// "EVENT_ID<TAB>API_FLAGS(hex)<TAB>FILE_ID<TAB>PATH", ending when the API says the history is done.
//
//   clang -framework CoreServices -o fsevents-history fsevents-history.c
//   sudo ./fsevents-history / 0 > api.tsv          # on the Mac (or VM) whose volume is examined, then image it
//
// Run as root on a macOS 27 VM, it gave an event per on-disk record: match its lines to cdexp's rows by event ID. Its
// flags are kFSEventStreamEventFlag* values, not the on-disk bits; its paths start at "/" for the Data volume's
// records, and events of other volumes (/Volumes/..., /System/Volumes/...) are in those volumes' own histories.
#include <CoreServices/CoreServices.h>
#include <stdio.h>
#include <stdlib.h>

static void callback(ConstFSEventStreamRef s, void *info, size_t n, void *paths, const FSEventStreamEventFlags flags[],
                     const FSEventStreamEventId ids[]) {
    CFArrayRef list = (CFArrayRef)paths;
    for (size_t i = 0; i < n; i++) {
        if (flags[i] & kFSEventStreamEventFlagHistoryDone) {
            fflush(stdout);
            exit(0);
        }
        CFDictionaryRef d = CFArrayGetValueAtIndex(list, i);
        CFStringRef p = CFDictionaryGetValue(d, kFSEventStreamEventExtendedDataPathKey);
        CFNumberRef f = CFDictionaryGetValue(d, kFSEventStreamEventExtendedFileIDKey);
        long long inode = -1;
        if (f) CFNumberGetValue(f, kCFNumberLongLongType, &inode);
        char buf[4096] = "";
        if (p) CFStringGetCString(p, buf, sizeof buf, kCFStringEncodingUTF8);
        printf("%llu\t%08x\t%lld\t%s\n", (unsigned long long)ids[i], (unsigned)flags[i], inode, buf);
    }
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    CFStringRef path = CFStringCreateWithCString(NULL, argv[1], kCFStringEncodingUTF8);
    CFArrayRef paths = CFArrayCreate(NULL, (const void **)&path, 1, &kCFTypeArrayCallBacks);
    FSEventStreamRef s = FSEventStreamCreate(NULL, callback, NULL, paths, strtoull(argv[2], NULL, 0), 0,
        kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes |
        kFSEventStreamCreateFlagUseExtendedData | kFSEventStreamCreateFlagNoDefer);
    dispatch_queue_t q = dispatch_queue_create("o", NULL);
    FSEventStreamSetDispatchQueue(s, q);
    FSEventStreamStart(s);
    sleep(600);
    return 1;
}
