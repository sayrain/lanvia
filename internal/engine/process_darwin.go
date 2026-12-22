//go:build darwin && cgo

package engine

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

struct flow_owner {
    int v4, tcp;
    uint16_t local, remote;
    const void *source, *destination;
};

// Only compare connected sockets of the current user. An unconnected UDP
// wildcard or a local-port match alone is not sufficient to attribute traffic.
static int matches(struct socket_info *s, const struct flow_owner *f) {
    struct in_sockinfo *address=NULL;
    if (f->tcp && s->soi_kind==SOCKINFO_TCP && s->soi_protocol==IPPROTO_TCP)
        address=&s->soi_proto.pri_tcp.tcpsi_ini;
    if (!f->tcp && s->soi_kind==SOCKINFO_IN && s->soi_protocol==IPPROTO_UDP)
        address=&s->soi_proto.pri_in;
    if (!address || (uint16_t)address->insi_lport!=f->local ||
        (uint16_t)address->insi_fport!=f->remote) return 0;
    if (f->v4) {
        return (address->insi_vflag & INI_IPV4) &&
            !memcmp(f->source,&address->insi_laddr.ina_46.i46a_addr4,4) &&
            !memcmp(f->destination,&address->insi_faddr.ina_46.i46a_addr4,4);
    }
    return (address->insi_vflag & INI_IPV6) &&
        !memcmp(f->source,&address->insi_laddr.ina_6,16) &&
        !memcmp(f->destination,&address->insi_faddr.ina_6,16);
}

static int checkOwner(pid_t pid, const struct flow_owner *f, char *out, int capacity, char *pathOut, int pathCapacity) {
    if (pid < 1 || pid == getpid()) return 0;
    struct proc_bsdinfo info={0};
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info) ||
        info.pbi_uid!=getuid()) return 0;
    struct proc_fdinfo fds[4096];
    int bytes=proc_pidinfo(pid,PROC_PIDLISTFDS,0,fds,sizeof(fds));
    if (bytes<=0 || bytes>sizeof(fds)) return 0;
    for (int j=0; j<bytes / sizeof(struct proc_fdinfo); ++j) {
        if (fds[j].proc_fdtype!=PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo fd={0};
        if (proc_pidfdinfo(pid,fds[j].proc_fd,PROC_PIDFDSOCKETINFO,&fd,sizeof(fd)) != sizeof(fd)) continue;
        if (matches(&fd.psi,f) && proc_name(pid,out,capacity)>0) {
            if (pathOut && pathCapacity > 0) {
                if (proc_pidpath(pid, pathOut, (uint32_t)pathCapacity) <= 0) {
                    pathOut[0] = 0;
                }
            }
            return pid;
        }
    }
    return 0;
}
static int ownerOfSocket(int local, int remote, int tcp, int length, void *src, void *dst, int *recent, int size, char *out, int capacity, char *pathOut, int pathCapacity) {
    struct flow_owner flow={length==4,tcp,htons(local),htons(remote),src,dst};
    for(int i=0; i<size && recent[i];i++)
        if(checkOwner(recent[i],&flow,out,capacity,pathOut,pathCapacity))return recent[i];
    int count=proc_listallpids(NULL,0);
    if(count<=0 || count>65536) return 0;
    int bytes=(count+128)*sizeof(pid_t);
    pid_t *ids=calloc(1,bytes);
    if(!ids)return 0;
    count=proc_listallpids(ids,bytes);
    if(count>bytes/sizeof(pid_t))count=bytes/sizeof(pid_t);
    int pid=0;
    for(int i=0;i<count && !pid;i++)pid=checkOwner(ids[i],&flow,out,capacity,pathOut,pathCapacity);
    free(ids);
    return pid;
}
*/
import "C"

import (
	"net/netip"
	"sync"
	"unsafe"
)

// Retain a short list of candidate PIDs only. Recheck the owner, socket and
// name on every match, including after PID reuse. Never inspect argv or env.
var owners struct {
	sync.Mutex
	recent [12]C.int
}
var processQueries = make(chan struct{}, 4)

func processName(source, destination netip.AddrPort, network string) string {
	name, _ := processIdentity(source, destination, network)
	return name
}

func processIdentity(source, destination netip.AddrPort, network string) (string, string) {
	src, dst := source.Addr().Unmap(), destination.Addr().Unmap()
	if !source.IsValid() || !destination.IsValid() || source.Port() == 0 || destination.Port() == 0 || src.BitLen() != dst.BitLen() || src.Zone() != "" || dst.Zone() != "" || network != "tcp" && network != "udp" {
		return "", ""
	}
	processQueries <- struct{}{}
	defer func() { <-processQueries }()
	owners.Lock()
	recent := owners.recent
	owners.Unlock()
	var buf [256]C.char
	var pathBuf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	var tcp C.int
	if network == "tcp" {
		tcp = 1
	}
	a, b := src.AsSlice(), dst.AsSlice()
	pid := C.ownerOfSocket(C.int(source.Port()), C.int(destination.Port()), tcp, C.int(len(a)), unsafe.Pointer(&a[0]), unsafe.Pointer(&b[0]), &recent[0], C.int(len(recent)), &buf[0], C.int(len(buf)), &pathBuf[0], C.int(len(pathBuf)))
	if pid <= 0 {
		return "", ""
	}
	owners.Lock()
	current := owners.recent[:]
	i := 0
	for i < len(current)-1 && current[i] != pid {
		i++
	}
	copy(current[1:], current[:i])
	current[0] = pid
	owners.Unlock()
	return C.GoString(&buf[0]), C.GoString(&pathBuf[0])
}
