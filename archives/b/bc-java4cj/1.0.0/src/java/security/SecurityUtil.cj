// SecurityUtil.cj — 自动翻译
// 源: java.security.SecurityUtil
// 模块: java::security

class SecurityUtil {

    static public func getImplementation(baseName: String, algorithm: String, prov: Provider): Implementation {
    var alias: String
    while ((alias = prov.getProperty("Alg.Alias." + baseName + "." + algorithm)) != null) {
        algorithm = alias
    }
    let className: String = prov.getProperty(baseName + "." + algorithm)
    if (className != null)        {
            try
            {
                return new Implementation(Type.forName(className).newInstance(), prov);
            }
            catch (ClassNotFoundException e)
            {
                throw new IllegalStateException(
                    "algorithm " + algorithm + " in provider " + prov.name + " but no class found!");
            }
            catch (Exception e)
            {
                throw new IllegalStateException(
                    "algorithm " + algorithm + " in provider " + prov.name + " but class inaccessible!") {
        ;
            }
    }
    return null
    }

}