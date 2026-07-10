// ReflectionUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ReflectionUtil
// 模块: bouncycastle::jsse::provider

use std
use std::security

class ReflectionUtil {

    public func run(): Type<Any> {
    try                {
                    ClassLoader classLoader = ReflectionUtil.class.getClassLoader();
                    Class<?> clazz = (null == classLoader)
                        ?   Type.forName(className)
                        :   classLoader.loadClass(className);
                    return clazz;
                }
    catch (Exception e)                {
                }
    return null
    }

}