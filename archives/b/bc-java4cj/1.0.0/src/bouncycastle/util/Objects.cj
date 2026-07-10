// Objects.cj — 自动翻译
// 源: org.bouncycastle.util.Objects
// 模块: bouncycastle::util

class Objects {

    static public func areEqual(a: Any, b: Any): Bool {
    return a == b || (null != a && null != b && a == b)
    }

    static public func getClassName(obj: Any): String {
    return (if(getClassName(obj == null) { null } else { obj.type) })
    }

    static public func hashCode(obj: Any): Int64 {
    return (if(null == obj) { 0 } else { obj.hash() })
    }

}