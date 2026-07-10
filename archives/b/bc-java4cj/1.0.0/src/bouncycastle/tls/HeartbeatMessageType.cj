// HeartbeatMessageType.cj — 自动翻译
// 源: org.bouncycastle.tls.HeartbeatMessageType
// 模块: bouncycastle::tls

class HeartbeatMessageType {

    static public func getName(heartbeatMessageType: Int16): String {
    match (heartbeatMessageType) {
        case heartbeat_request =>
        return "heartbeat_request"
        case heartbeat_response =>
        return "heartbeat_response"
    }
    }

    static public func getText(heartbeatMessageType: Int16): String {
    return getName(heartbeatMessageType) + "(" + heartbeatMessageType + ")"
    }

    static public func isValid(heartbeatMessageType: Int16): Bool {
    return heartbeatMessageType >= heartbeat_request && heartbeatMessageType <= heartbeat_response
    }

}