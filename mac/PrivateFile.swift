import Foundation
import Darwin

enum PrivateFile {
    // Open the same regular file the panel selected, without following a
    // symlink or blocking on a substituted device or FIFO.
    static func read(_ url:URL,limit:Int) throws -> String {
        guard url.isFileURL, limit>0 else {throw CocoaError(.fileReadInvalidFileName)}
        let fd=open(url.path,O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW)
        guard fd>=0 else { throw CocoaError(.fileReadNoPermission) }
        let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer { try? file.close() }
        var info=stat()
        guard fstat(fd,&info)==0,info.st_mode&S_IFMT==S_IFREG,
              info.st_size>=0,info.st_size<=limit else { throw CocoaError(.fileReadTooLarge) }
        var bytes=Data()
        while let chunk=try file.read(upToCount:min(64*1024,limit+1-bytes.count)), !chunk.isEmpty {
            bytes.append(chunk)
            if bytes.count>limit { throw CocoaError(.fileReadTooLarge) }
        }
        guard bytes.count==info.st_size,let text=String(data:bytes,encoding:.utf8) else { throw CocoaError(.fileReadCorruptFile) }
        return text
    }

    // Create a 0600 file before writing a single byte. A newly appeared file
    // must never be silently overwritten after the user's save confirmation.
    static func write(_ text:String,to url:URL) throws {
        guard url.isFileURL else {throw CocoaError(.fileWriteInvalidFileName)}
        let parent=open(url.deletingLastPathComponent().path,O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW)
        guard parent>=0 else {throw CocoaError(.fileWriteNoPermission)}
        defer { close(parent) }
        let name=url.lastPathComponent
        guard name != ".", name != "..", !name.isEmpty, !name.contains("/") else { throw CocoaError(.fileWriteInvalidFileName) }
        var old=stat()
        let replacing=fstatat(parent,name,&old,AT_SYMLINK_NOFOLLOW)==0
        if replacing {
            guard old.st_uid==geteuid(),old.st_nlink==1,old.st_mode&S_IFMT==S_IFREG else {throw CocoaError(.fileWriteNoPermission)}
        } else if errno != ENOENT {throw CocoaError(.fileWriteNoPermission)}
        let tmp=".lanvia-"+UUID().uuidString
        let fd=openat(parent,tmp,O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_WRONLY,0o600)
        guard fd>=0 else {throw CocoaError(.fileWriteNoPermission)}
        var cleanup=true
        defer { if cleanup {unlinkat(parent,tmp,0)} }
        let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        try file.write(contentsOf:Data(text.utf8))
        try file.synchronize()
        try file.close()
        if replacing {
            var current=stat()
            guard fstatat(parent,name,&current,AT_SYMLINK_NOFOLLOW)==0,current.st_dev==old.st_dev,
                  current.st_ino==old.st_ino,current.st_size==old.st_size,
                  current.st_ctimespec.tv_sec==old.st_ctimespec.tv_sec,
                  current.st_ctimespec.tv_nsec==old.st_ctimespec.tv_nsec,
                  renameat(parent,tmp,parent,name)==0 else {throw CocoaError(.fileWriteFileExists)}
        }else{
            guard renameatx_np(parent,tmp,parent,name,UInt32(RENAME_EXCL))==0 else {throw CocoaError(.fileWriteFileExists)}
        }
        cleanup=false
    }
}
