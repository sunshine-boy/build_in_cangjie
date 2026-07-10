// GeneralNamesBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.GeneralNamesBuilder
// 模块: bouncycastle::asn1::x509

use std::collection

class GeneralNamesBuilder {

    public func addNames(names: GeneralNames): GeneralNamesBuilder {
    let n: Array<GeneralName> = names.getNames()
    var i = 0
    while (i != n.size) {
        this.names.addElement(n[i])
        i++
    }
    return this
    }

    public func addName(name: GeneralName): GeneralNamesBuilder {
    names.addElement(name)
    return this
    }

    public func build(): GeneralNames {
    let tmp: Array<GeneralName> = Array<GeneralName>(names.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = (GeneralName)names.elementAt(i)
        i++
    }
    return GeneralNames(tmp)
    }

}