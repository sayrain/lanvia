// Offline packaging tool. Never linked into the application.
import Foundation
import CryptoKit
import Darwin

enum SigningError:Error {case arguments,permissions,identity,invalid}
@main enum SignUpdate {
    static func main() {
        do {try perform()}
        catch { FileHandle.standardError.write(Data("签名操作失败。请检查独立密钥、文件权限、清单和公钥。\n".utf8));exit(1) }
    }

    static func perform() throws {
        let args=CommandLine.arguments
        guard args.count==3 || args.count==4 else {throw SigningError.arguments}
        let file=URL(fileURLWithPath:args[2]).standardizedFileURL
        let parent=file.deletingLastPathComponent()
        var dir=stat()
        guard parent.resolvingSymlinksInPath().path==parent.path,
              lstat(parent.path,&dir)==0, dir.st_uid==getuid(), dir.st_mode & 0o077==0,
              dir.st_mode & S_IFMT == S_IFDIR, getuid() != 0 else {throw SigningError.permissions}
        if args[1]=="create" && args.count==3 {
            let key=Curve25519.Signing.PrivateKey()
            let fd=open(file.path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
            guard fd>=0 else {throw SigningError.permissions}
            let stream=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
            try stream.write(contentsOf:key.rawRepresentation)
            try stream.synchronize()
            try stream.close()
            print(key.publicKey.rawRepresentation.base64EncodedString())
            return
        }
        guard args[1]=="sign",args.count==4 else {throw SigningError.arguments}
        let fd=open(file.path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else {throw SigningError.permissions}
        defer {close(fd)}
        var meta=stat()
        guard fstat(fd,&meta)==0, meta.st_mode & S_IFMT == S_IFREG, meta.st_uid==getuid(),
              meta.st_mode & 0o077==0,meta.st_nlink==1,meta.st_size==32,
              let bytes=try FileHandle(fileDescriptor:fd,closeOnDealloc:false).read(upToCount:32)
              else {throw SigningError.permissions}
        let key=try Curve25519.Signing.PrivateKey(rawRepresentation:bytes)
        guard key.publicKey.rawRepresentation.base64EncodedString()==args[3] else {throw SigningError.identity}
        let input=FileHandle.standardInput.readDataToEndOfFile()
        guard input.count<8192,!input.isEmpty else {throw SigningError.invalid}
        let sig=try key.signature(for:input)
        guard key.publicKey.isValidSignature(sig,for:input) else {throw SigningError.invalid}
        print(sig.base64EncodedString())
    }
}
