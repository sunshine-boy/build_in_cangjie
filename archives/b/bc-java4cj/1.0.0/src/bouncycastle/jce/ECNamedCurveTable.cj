// ECNamedCurveTable.cj — 自动翻译
// 源: org.bouncycastle.jce.ECNamedCurveTable
// 模块: bouncycastle::jce

use std::collection

class ECNamedCurveTable {

    static public func getByName(name: String): String {
    if (name == null) {
        return null
    }
    return (curves[name] as String)
    }

    static public func getNames(): Enumeration {
    return curves.keys()
    }

    static public func addCurve(name: String, oid: String) {
    curves.put(name, oid)
    }

}