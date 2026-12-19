import AppKit

extension NativeChecks {
    // Exercise the signed core, form and native menu without a status item,
    // a visible window, a system service or a persistent configuration.
    static func checkVerification(_ c:Core) async throws {
        let data=FileHandle.standardInput.readDataToEndOfFile()
        guard let input=try JSONSerialization.jsonObject(with:data) as? Fields,
              let url=URL(string:input.string("gateway")),url.scheme=="https",url.host=="127.0.0.1",url.port != nil,
              NSApp.activationPolicy() == .prohibited else {throw Failure.check("loopback QA only")}
        let delivered=input.bool("delivered")
        let kind=delivered ? "message":"token"
        let profile:Fields=["name":"本地测试网关","type":"easyconnect","gateway":input.string("gateway"),
                            "username":input.string("username"),"ca":input.string("ca")]
        _=try await reply(c,"saveProfile",["profile":profile])
        try await wait("temporary gateway"){c.current.string("gateway")==input.string("gateway")}
        let auth=Authentication(core:c), nav=Navigation()
        let status=StatusMenu(core:c,navigation:nav)
        c.updated={ [weak auth] in auth?.update() }
        defer {c.updated=nil;auth.suspend()}
        func begin(_ action:String) async throws {
            auth.start(c.current,action:action)
            guard let size=auth.qaPanel?.frame.size else {throw Failure.check("missing credential form")}
            auth.qaCredentials(input.string("username"),input.string("password"))
            try await wait("gateway challenge"){c.phase == .otp && auth.qaField?.isEnabled==true}
            guard let field=auth.qaField,let panel=auth.qaPanel else {throw Failure.check("missing secure code field")}
            let title=delivered ? "验证码":"动态口令"
            try check(c.vpn.string("codeKind")==kind && c.phaseLabel=="等待"+title,"incorrect code instructions")
            try check(!panel.isVisible && panel.frame.size==size && field.stringValue.isEmpty &&
                      field.font?.pointSize==12 && field.placeholderAttributedString?.string.contains(delivered ? "收到":"当前")==true,
                      "challenge layout, placeholder or isolation")
            status.menuNeedsUpdate(status.menu)
            try check(status.menu.item(withTitle:"输入"+title+"…") != nil,"missing matching status menu command")
        }
        try await begin("test")
        auth.cancelAuth()
        try await wait("cancelled verification"){c.phase == .off && auth.qaPanel==nil}
        try await begin("connect")
        guard let panel=auth.qaPanel else {throw Failure.check("missing verification panel")}
        let challenge=c.vpn.number("challenge")
        let count=auth.promptCount
        auth.update()
        try check(auth.promptCount==count,"duplicated verification prompt")
        try await paired(panel,"verification-"+kind)
        auth.qaSubmit("000000")
        try await wait("code retry"){c.phase == .otp && c.vpn.number("challenge") != challenge && auth.qaField?.isEnabled==true}
        try check(auth.qaPanel === panel && auth.qaField?.stringValue=="" && c.lastError.contains(delivered ? "验证码":"动态口令"),
                  "retry used wrong method, retained a secret or created a second panel")
        try await paired(panel,"verification-retry-"+kind)
        auth.qaSubmit("000000")
        try await wait("reject reused code"){c.vpn.string("failure")=="reused" && auth.qaField?.isEnabled==true}
        try check(auth.qaField?.stringValue=="" && c.issue.isEmpty && c.lastError.contains(delivered ? "验证码":"口令"),
                  "reused code error must stay in this challenge")
        auth.qaSubmit(input.string("otp"))
        try await wait("mock tunnel"){c.phase == .connected && auth.qaPanel==nil}
        _=try await reply(c,"disconnect")
        try await wait("mock disconnect"){c.phase == .off}
        let logs=try await reply(c,"logs").rows("data")
        let exported=LogItem.sanitized(logs)
        try check(exported.contains(delivered ? "等待验证码":"等待动态口令"),"log missed challenge")
        for value in [input.string("password"),input.string("otp"),"000000",input.string("gateway")] {
            try check(!exported.contains(value),"sensitive authentication fields in log")
        }
        let issue:Fields=["failure":"unsupported","authIssue":["stage":"password","service":"auth/radius","number":"8"]]
        let hint=Message.vpnFailure(issue)
        try check(hint.contains("提交账号密码后") && hint.contains("RADIUS") && hint.contains("类型 8"),"missing safe verification detail")
        let unsafe:Fields=["failure":"unsupported","authIssue":["stage":"private","service":"auth/private","number":"123456"]]
        let safe=Message.vpnFailure(unsafe)
        try check(!safe.contains("private") && !safe.contains("123456"),"unsafe unknown service")
        print("Native verification ·",kind,"· cancel, retry, same panel, menu, log privacy, tunnel and logout")
    }
}
