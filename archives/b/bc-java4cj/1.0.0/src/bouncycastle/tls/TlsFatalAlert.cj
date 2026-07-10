// TlsFatalAlert.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsFatalAlert
// 模块: bouncycastle::tls

class TlsFatalAlert {

    static public func getMessage(alertDescription: Int16, detailMessage: String): String {
    let msg: String = AlertDescription.getText(alertDescription)
    if (null != detailMessage) {
        msg += "; " + detailMessage
    }
    return msg
    }

    public func getAlertDescription(): Int16 {
    return alertDescription
    }

}