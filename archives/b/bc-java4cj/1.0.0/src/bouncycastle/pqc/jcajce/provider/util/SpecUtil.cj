// SpecUtil.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.util.SpecUtil
// 模块: bouncycastle::pqc::jcajce::provider::util

use std
use std::security

class SpecUtil {

    static public func getNameFrom(paramSpec: final AlgorithmParameterSpec): String {
    return (String)AccessController.doPrivileged(new PrivilegedAction()        {
            public Object run()
            {
                try
                {
                    Method m = paramSpec.type.getMethod("getName", NO_PARAMS);

                    return m.invoke(paramSpec, NO_ARGS);
                }
                catch (Exception e)
                {
                    // ignore - maybe log?
                }

                return null;
            }
        }
    )
    }

    public func run(): Any {
    try                {
                    Method m = paramSpec.type.getMethod("getName", NO_PARAMS);

                    return m.invoke(paramSpec, NO_ARGS);
                }
    catch (Exception e)                {
                    // ignore - maybe log?
                }
    return null
    }

}