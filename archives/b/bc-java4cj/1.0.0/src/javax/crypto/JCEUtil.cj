// JCEUtil.cj — 自动翻译
// 源: javax.crypto.JCEUtil
// 模块: javax::crypto

use std::collection
use std::security

class JCEUtil {

    public func findImplementation(baseName: String, algorithm: String, prov: Provider): Implementation {
    var alias: String
    while ((alias = prov.getProperty("Alg.Alias." + baseName + "." + algorithm)) != null) {
        algorithm = alias
    }
    let className: String = prov.getProperty(baseName + "." + algorithm)
    if (className != null)        {
            try
            {
                Class       cls;
                ClassLoader clsLoader = prov.type.getClassLoader();

                if (clsLoader != null)
                {
                    cls = clsLoader.loadClass(className);
                }
                else
                {
                    cls = Type.forName(className);
                }

                return new Implementation(cls.newInstance(), prov);
            }
            catch (ClassNotFoundException e)
            {
                throw new IllegalStateException(
                    "algorithm " + algorithm + " in provider " + prov.name + " but no class \"" + className + "\" found!");
            }
            catch (Exception e)
            {
                throw new IllegalStateException(
                    "algorithm " + algorithm + " in provider " + prov.name + " but class \"" + className + "\" inaccessible!") {
        ;
            }
    }
    return null
    }

}