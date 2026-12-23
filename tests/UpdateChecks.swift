import Foundation
import CryptoKit

/// Exercise the release verifier with disposable Ed25519 material. No network.
@main enum UpdateChecks {
    static func main() throws {
        let key=Curve25519.Signing.PrivateKey()
        let source=UpdateSource(bundleID:"local.lanvia.test",version:"0.9.2",build:11,
                                key:key.publicKey.rawRepresentation.base64EncodedString(),
                                feed:URL(string:UpdateSource.base+"latest/download/"+UpdateSource.manifest)!,
                                repository:"1501732920",
                                certLeaf:"c87ab4f9bd32cae6427b4d7a11c3afa9ef119842")
        precondition(source.certLeaf.count==40)
        let sha=UpdatePackage.digest(Data("zip".utf8))
        let base:[String:Any]=["schema":1,"repository":source.repository,"platform":"macos-arm64",
            "bundleID":source.bundleID,"version":"0.9.10","build":12,"minimumOS":"15.0",
            "size":3,"sha256":sha,"tree":sha,"cdhash":String(sha.prefix(40))]
        func envelope(_ change:[String:Any]=[:],wrongKey:Bool=false)throws->Data {
            var values=base.merging(change){_,new in new}
            if values["asset"]==nil {values["asset"]="Lanvia-"+(values["version"] as! String)+"-arm64.zip"}
            let payload=try JSONSerialization.data(withJSONObject:values,options:.sortedKeys)
            let signer=wrongKey ? Curve25519.Signing.PrivateKey():key
            return try JSONEncoder().encode(UpdatePackage.Envelope(payload:payload,signature:signer.signature(for:payload)))
        }
        var rejects=0
        func mustReject(_ reason:UpdateFailure,_ test:() throws ->Void)throws {
            do {try test();fatalError("accepted invalid input, expected \(reason)")}
            catch let error as UpdateFailure {
                precondition(error==reason,"unexpected failure \(error) vs \(reason)")
                rejects+=1
            }
        }
        guard let release=try UpdatePackage.verify(envelope(),source:source),
              try UpdatePackage.verify(envelope(["version":"0.9.2","build":11]),source:source)==nil
        else {fatalError("wrong comparison")}
        try release.checkArchive(Data("zip".utf8))
        precondition(release.url.absoluteString==UpdateSource.base+"download/v0.9.10/Lanvia-0.9.10-arm64.zip")
        for bad in ["zip!","Zip","zi",""] {try mustReject(.archive){try release.checkArchive(Data(bad.utf8))}}
        for bytes in [Data(),Data(repeating:42,count:UpdatePackage.maxFeed+1),try envelope(wrongKey:true)] {
            try mustReject(.signature){_=try UpdatePackage.verify(bytes,source:source)}
        }
        for text in ["-1.2.3","1.02.3","0.9","","1.2.3.4","1..3","1.2.3-rc1","1.2.3\n","1.2.3/../4","123456789.0.0","1.2.+3","1.2.３"] {
            try mustReject(.metadata){_=try UpdatePackage.verify(envelope(["version":text]),source:source)}
        }
        let attacks:[[String:Any]]=[
            ["version":"0.9.2"],["version":"0.9.1"],["build":10],["build":11],["build":0],
            ["schema":2],["build":1.1],["repository":"123"],["platform":"macos-x64"],["bundleID":"org.example"],
            ["size":0],["size":UpdatePackage.maxSize+1],["sha256":sha.uppercased()],["tree":"0"],
            ["asset":"../Lanvia.app"],["asset":"https://example.org/payload"],["cdhash":"*"],["minimumOS":"15"]]
        for attack in attacks {try mustReject(.metadata){_=try UpdatePackage.verify(envelope(attack),source:source)}}
        try mustReject(.system){_=try UpdatePackage.verify(envelope(["minimumOS":"999.0"]),source:source)}
        let tag=UpdateSource.base+"download/v0.9.10/"+UpdateSource.manifest
        let cdn="https://release-assets.githubusercontent.com/github-production-release-asset/1501732920/af5b-254c"
        precondition(source.permitsRedirect(URL(string:tag)!,from:source.feed))
        precondition(!source.permitsRedirect(URL(string:tag)!,from:release.url))
        precondition(source.permitsRedirect(URL(string:cdn+"?token=fixture")!,from:release.url))
        for target in [tag+"?x=1",tag+"#fr",tag.replacingOccurrences(of:"v0.9.10",with:"vdev"),
                       tag.replacingOccurrences(of:"sayrain",with:"other"),
                       cdn.replacingOccurrences(of:"1501732920",with:"1"),cdn+"/extra",
                       cdn.replacingOccurrences(of:".com/",with:".com:8042/"),
                       cdn.replacingOccurrences(of:"https://",with:"https://user:pass@"),
                       cdn.replacingOccurrences(of:"https://",with:"http://"),
                       cdn.replacingOccurrences(of:"githubusercontent.com",with:"githubusercontent.com.example.org"),
                       "file:///Applications/Lanvia.app","https://example.org","https://github.com/"] {
            precondition(!source.permitsRedirect(URL(string:target)!,from:source.feed),target)
            rejects+=1
        }
        let fm=FileManager.default
        let parent=fm.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("lanvia-test-"+UUID().uuidString)
        try fm.createDirectory(at:parent,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer {try? fm.removeItem(at:parent)}
        let app=parent.appendingPathComponent("Lanvia.app")
        try fm.createDirectory(at:app,withIntermediateDirectories:false)
        try mustReject(.installLocation){try UpdateStage.checkLocation(app)}
        let child=app.appendingPathComponent("file")
        let other=app.appendingPathComponent("link")
        try Data("a".utf8).write(to:child)
        // Root spelling must not leak into the signed relative path.
        try fm.setAttributes([.posixPermissions:0o644],ofItemAtPath:child.path)
        let tree=try UpdateStage.fingerprint(app)
        let fileDigest=UpdatePackage.digest(Data("a".utf8))
        precondition(tree==UpdatePackage.digest(Data("file\t-\t\(fileDigest)\n".utf8)))
        let deeper=app.appendingPathComponent("Contents/Resources/文 件")
        try fm.createDirectory(at:deeper.deletingLastPathComponent(),withIntermediateDirectories:true)
        try Data("a".utf8).write(to:deeper)
        try fm.setAttributes([.posixPermissions:0o644],ofItemAtPath:deeper.path)
        let nested=try UpdateStage.fingerprint(app)
        let stage=UpdateStage(live:app,nonce:UUID())
        try fm.createDirectory(at:stage.folder,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        let zip=parent.appendingPathComponent("update.zip")
        try UpdateStage.run("/usr/bin/ditto",["-c","-k","--keepParent",app.path,zip.path])
        try stage.extractArchive(zip)
        let extracted=try UpdateStage.fingerprint(stage.replacement)
        precondition(extracted==nested && stage.replacement.pathExtension.isEmpty)
        precondition(!fm.fileExists(atPath:stage.folder.appendingPathComponent("Lanvia.app").path))
        try mustReject(.storage){try stage.extractArchive(zip)}
        // A transaction that the installer has claimed may contain the only
        // working rollback copy. A stale preference must not erase it.
        try fm.createDirectory(at:stage.pending,withIntermediateDirectories:false)
        try stage.claimPending()
        stage.discardInterruptedDownload()
        precondition(fm.fileExists(atPath:stage.replacement.path))
        try mustReject(.storage){try stage.claimPending()}
        try fm.createDirectory(at:stage.pending,withIntermediateDirectories:false)
        try Data("receipt".utf8).write(to:stage.receipt)
        stage.discardInterruptedDownload()
        precondition(fm.fileExists(atPath:stage.receipt.path))
        try fm.removeItem(at:stage.receipt)
        stage.discardInterruptedDownload()
        precondition(!fm.fileExists(atPath:stage.folder.path))
        stage.discard()
        precondition(!fm.fileExists(atPath:stage.folder.path) && fm.fileExists(atPath:app.path))
        let expected="Contents/Resources/文 件\t-\t\(fileDigest)\nfile\t-\t\(fileDigest)\n"
        precondition(nested==UpdatePackage.digest(Data(expected.utf8)))
        try fm.removeItem(at:deeper)
        try Data("b".utf8).write(to:child)
        let changed=try UpdateStage.fingerprint(app)
        precondition(tree != changed)
        try fm.setAttributes([.posixPermissions:0o755],ofItemAtPath:child.path)
        let executable=try UpdateStage.fingerprint(app)
        precondition(executable != changed)
        try fm.linkItem(at:child,to:other)
        try mustReject(.bundle){_=try UpdateStage.fingerprint(app)}
        try fm.removeItem(at:other)
        try fm.createSymbolicLink(at:other,withDestinationURL:child)
        try mustReject(.bundle){_=try UpdateStage.fingerprint(app)}
        try fm.removeItem(at:other)
        try fm.setAttributes([.posixPermissions:0o666],ofItemAtPath:child.path)
        try mustReject(.bundle){_=try UpdateStage.fingerprint(app)}
        print("Update verifier passed · signed numerical version order, digest and modes · \(rejects) invalid inputs rejected")
    }
}
