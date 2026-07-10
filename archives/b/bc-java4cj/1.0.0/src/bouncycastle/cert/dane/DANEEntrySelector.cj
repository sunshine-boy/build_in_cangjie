// DANEEntrySelector.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.DANEEntrySelector
// 模块: bouncycastle::cert::dane

use bouncycastle::util::Selector

class DANEEntrySelector {

    public func match(obj: Any): Bool {
    let dEntry: DANEEntry = (obj as DANEEntry)
    return dEntry.getDomainName().equals(domainName)
    }

    public func clone(): Any {
    return this
    }

    public func getDomainName(): String {
    return domainName
    }

}