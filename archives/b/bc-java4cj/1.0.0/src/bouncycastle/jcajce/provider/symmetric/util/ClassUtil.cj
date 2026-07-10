// ClassUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.ClassUtil
// 模块: bouncycastle::jcajce::provider::symmetric::util

use std::security

class ClassUtil {

    static public func loadClass(sourceClass: Type, className: final String): Type {
    try        {
            ClassLoader loader = sourceClass.getClassLoader();

            if (loader != null)
            {
                return loader.loadClass(className);
            }
            else
            {
                return (Class)AccessController.doPrivileged(new PrivilegedAction()
                {
                    public Object run()
                    {
                        try
                        {
                            ClassLoader classLoader = ClassLoader.getSystemClassLoader();

                            return classLoader.loadClass(className);
                        }
                        catch (Exception e)
                        {
                            // ignore - maybe log?
                        }

                        return null;
                    }
                });
            }
        }
    catch (ClassNotFoundException e)        {
            // ignore - maybe log?
        }
    return null
    }

    public func run(): Any {
    try                        {
                            ClassLoader classLoader = ClassLoader.getSystemClassLoader();

                            return classLoader.loadClass(className);
                        }
    catch (Exception e)                        {
                            // ignore - maybe log?
                        }
    return null
    }

}