import Foundation

/// One bounded, stateless GET. GitHub redirects to its own release storage.
/// The session has no credentials, cookies, cache, referrer or app identifiers.
final class UpdateDownload:NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let source:UpdateSource
    private let url:URL
    private let limit:Int
    private let lock=NSLock()
    private var session:URLSession?
    private var cancelled=false
    // These variables are owned by the session's serial delegate queue.
    private var result:CheckedContinuation<Data,Error>?
    private var bytes=Data()
    private var redirects=0
    private var failure:UpdateFailure?

    private init(_ source:UpdateSource,_ package:UpdatePackage?) {
        self.source=source
        url=package?.url ?? source.feed
        limit=package?.size ?? UpdatePackage.maxFeed
    }
    static func fetch(_ source:UpdateSource,package:UpdatePackage?=nil) async throws -> Data {
        let job=UpdateDownload(source,package)
        return try await withTaskCancellationHandler(operation:{
            try await withCheckedThrowingContinuation{job.start($0)}
        },onCancel:{job.cancel()})
    }
    private func start(_ reply:CheckedContinuation<Data,Error>){
        lock.lock()
        defer {lock.unlock()}
        if cancelled {reply.resume(throwing:UpdateFailure.cancelled);return}
        let config=URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies=false
        config.httpCookieStorage=nil
        config.urlCredentialStorage=nil
        config.urlCache=nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest=18
        config.timeoutIntervalForResource=url==source.feed ? 25:150
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        let client=URLSession(configuration:config,delegate:self,delegateQueue:nil)
        session=client
        result=reply
        var request=URLRequest(url:url)
        request.setValue("Lanvia-Updater",forHTTPHeaderField:"User-Agent")
        request.setValue("identity",forHTTPHeaderField:"Accept-Encoding")
        client.dataTask(with:request).resume()
    }
    private func cancel(){
        lock.lock()
        cancelled=true
        let current=session
        lock.unlock()
        current?.invalidateAndCancel()
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,
                    willPerformHTTPRedirection response:HTTPURLResponse,newRequest request:URLRequest,
                    completionHandler:@escaping(URLRequest?)->Void){
        redirects+=1
        guard redirects<=3,let next=request.url,source.permitsRedirect(next,from:url) else {
            failure = .source;completionHandler(nil);return
        }
        var clean=URLRequest(url:next)
        clean.setValue("Lanvia-Updater",forHTTPHeaderField:"User-Agent")
        clean.setValue("identity",forHTTPHeaderField:"Accept-Encoding")
        completionHandler(clean)
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,didReceive challenge:URLAuthenticationChallenge,
                    completionHandler:@escaping (URLSession.AuthChallengeDisposition,URLCredential?)->Void){
        let normal=challenge.protectionSpace.authenticationMethod==NSURLAuthenticationMethodServerTrust
        completionHandler(normal ? .performDefaultHandling:.cancelAuthenticationChallenge,nil)
    }
    func urlSession(_ session:URLSession,dataTask:URLSessionDataTask,didReceive response:URLResponse,
                    completionHandler:@escaping (URLSession.ResponseDisposition)->Void){
        guard let http=response as? HTTPURLResponse,http.statusCode==200,
              http.expectedContentLength<=Int64(limit) else {
            if failure==nil {failure=(response as? HTTPURLResponse)?.statusCode==404 ? .unavailable:.network}
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }
    func urlSession(_ session:URLSession,dataTask:URLSessionDataTask,didReceive data:Data){
        guard data.count<=limit-bytes.count else {
            failure = .archive; dataTask.cancel();return
        }
        bytes.append(data)
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,didCompleteWithError error:Error?){
        lock.lock()
        self.session=nil
        let aborted=cancelled
        lock.unlock()
        session.finishTasksAndInvalidate()
        let reply=result
        result=nil
        if aborted {reply?.resume(throwing:UpdateFailure.cancelled)}
        else if let failure {reply?.resume(throwing:failure)}
        else if error != nil || bytes.isEmpty {reply?.resume(throwing:UpdateFailure.network)}
        else {reply?.resume(returning:bytes)}
    }
}
