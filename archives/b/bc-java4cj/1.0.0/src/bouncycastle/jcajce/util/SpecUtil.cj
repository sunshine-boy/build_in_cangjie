// SpecUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.SpecUtil
// 模块: bouncycastle::jcajce::util

use std
use std::security

class SpecUtil {

    static public func getNameFrom(paramSpec: final AlgorithmParameterSpec): String {
    if (paramSpec instanceof NamedParameterSpec)        {
            return ((NamedParameterSpec)paramSpec).getName() {
    }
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

    static public func getContextFrom(paramSpec: final AlgorithmParameterSpec): Array<Int8> {
    return (byte[])AccessController.doPrivileged(new PrivilegedAction()        {
            public Object run()
            {
                try
                {
                    Method m = paramSpec.type.getMethod("getContext", NO_PARAMS);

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

}