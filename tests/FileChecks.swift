import Foundation

@main
struct FileChecks {
    static func main() throws {
        let fm=FileManager.default
        let folder=fm.temporaryDirectory.appendingPathComponent("lanvia-file-"+UUID().uuidString)
        try fm.createDirectory(at:folder,withIntermediateDirectories:false)
        defer {try? fm.removeItem(at:folder)}
        let file=folder.appendingPathComponent("fixture.txt")
        let link=folder.appendingPathComponent("link.txt")
        let text=String(repeating:"测试 sample\n",count:12000)
        try PrivateFile.write(text,to:file)
        let copy=try PrivateFile.read(file,limit:text.utf8.count)
        precondition(copy==text)
        precondition((try? PrivateFile.read(file,limit:text.utf8.count-1))==nil)
        let attributes=try fm.attributesOfItem(atPath:file.path)
        precondition((attributes[.posixPermissions] as? NSNumber)?.intValue==0o600)
        try fm.createSymbolicLink(at:link,withDestinationURL:file)
        precondition((try? PrivateFile.read(link,limit:1000000))==nil)
        precondition((try? PrivateFile.write("changed",to:link))==nil)
        let again=try PrivateFile.read(file,limit:text.utf8.count)
        precondition(again==text)
        try PrivateFile.write("replacement",to:file)
        let next=try PrivateFile.read(file,limit:64)
        precondition(next=="replacement")
        print("File import and 0600 export · size bound, symlink refusal and replacement passed")
    }
}
