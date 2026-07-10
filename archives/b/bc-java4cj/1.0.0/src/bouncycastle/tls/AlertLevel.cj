// AlertLevel.cj — 自动翻译
// 源: org.bouncycastle.tls.AlertLevel
// 模块: bouncycastle::tls

class AlertLevel {

    static public func getName(alertDescription: Int16): String {
    match (alertDescription) {
        case warning =>
        return "warning"
        case fatal =>
        return "fatal"
    }
    }

    static public func getText(alertDescription: Int16): String {
    return getName(alertDescription) + "(" + alertDescription + ")"
    }

}