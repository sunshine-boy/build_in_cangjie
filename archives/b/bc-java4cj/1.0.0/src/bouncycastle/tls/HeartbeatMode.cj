// HeartbeatMode.cj — 自动翻译
// 源: org.bouncycastle.tls.HeartbeatMode
// 模块: bouncycastle::tls

class HeartbeatMode {

    static public func getName(heartbeatMode: Int16): String {
    match (heartbeatMode) {
        case peer_allowed_to_send =>
        return "peer_allowed_to_send"
        case peer_not_allowed_to_send =>
        return "peer_not_allowed_to_send"
    }
    }

    static public func getText(heartbeatMode: Int16): String {
    return getName(heartbeatMode) + "(" + heartbeatMode + ")"
    }

    static public func isValid(heartbeatMode: Int16): Bool {
    return heartbeatMode >= peer_allowed_to_send && heartbeatMode <= peer_not_allowed_to_send
    }

}