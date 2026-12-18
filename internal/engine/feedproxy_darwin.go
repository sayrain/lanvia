//go:build darwin && cgo

package engine

/*
#cgo LDFLAGS: -framework CoreFoundation -framework CFNetwork
#include <CoreFoundation/CoreFoundation.h>
#include <CFNetwork/CFNetwork.h>
#include <stdlib.h>
#include <string.h>

// Resolve only the existing explicit HTTPS proxy for this origin. Never
// execute a PAC script, guess ports, or disregard a system bypass entry.
static int feedProxy(const char *origin) {
 int port = 0;
 CFDictionaryRef settings = CFNetworkCopySystemProxySettings();
 if (!settings) return 0;
 CFTypeRef enabled = CFDictionaryGetValue(settings,kCFNetworkProxiesHTTPSEnable);
 CFTypeRef explicitHost = CFDictionaryGetValue(settings,kCFNetworkProxiesHTTPSProxy);
 CFTypeRef explicitPort = CFDictionaryGetValue(settings,kCFNetworkProxiesHTTPSPort);
 int active = 0;
 if (!enabled || CFGetTypeID(enabled)!=CFNumberGetTypeID()
     || !CFNumberGetValue(enabled,kCFNumberIntType,&active) || active!=1
     || !explicitHost || !CFEqual(explicitHost,CFSTR("127.0.0.1")) || !explicitPort) {
    CFRelease(settings);
    return 0;
 }
 CFURLRef url = CFURLCreateWithBytes(NULL,(const UInt8 *)origin,strlen(origin),kCFStringEncodingASCII,NULL);
 CFArrayRef list = url ? CFNetworkCopyProxiesForURL(url,settings) : NULL;
 if (list && CFArrayGetCount(list)>0) {
   CFDictionaryRef item=CFArrayGetValueAtIndex(list,0);
   CFTypeRef type=CFDictionaryGetValue(item,kCFProxyTypeKey);
   CFTypeRef host=CFDictionaryGetValue(item,kCFProxyHostNameKey);
   CFTypeRef number=CFDictionaryGetValue(item,kCFProxyPortNumberKey);
   if (type && (CFEqual(type,kCFProxyTypeHTTPS)||CFEqual(type,kCFProxyTypeHTTP))
        && host && CFEqual(host,explicitHost) && number && CFEqual(number,explicitPort)
        && CFGetTypeID(number)==CFNumberGetTypeID()
        && !CFDictionaryContainsKey(item,kCFProxyUsernameKey)
        && !CFDictionaryContainsKey(item,kCFProxyPasswordKey)) {
      int value=0;
      if (CFNumberGetValue(number,kCFNumberIntType,&value) && value>=1024 && value<=65535) port=value;
   }
 }
 if (list) CFRelease(list);
 if (url) CFRelease(url);
 CFRelease(settings);
 return port;
}
*/
import "C"
import "unsafe"

func systemFeedProxy(host string) uint16 {
	origin := C.CString("https://" + host + "/")
	defer C.free(unsafe.Pointer(origin))
	return uint16(C.feedProxy(origin))
}
