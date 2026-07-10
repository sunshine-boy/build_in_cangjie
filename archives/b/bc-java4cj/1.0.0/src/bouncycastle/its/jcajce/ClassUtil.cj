// ClassUtil.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.ClassUtil
// 模块: bouncycastle::its::jcajce

use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::util::Integers
use std
use std::security

class ClassUtil {

    static public func getGCMSpec(nonce: Array<final byte>, tagSize: final int): AlgorithmParameterSpec {
    if (gcmSpecClass != null)        {
              try
              {
                  return (AlgorithmParameterSpec)AccessController.doPrivileged(new PrivilegedAction()
                  {
                      @Override
                      public Object run()
                      {
                          try
                          {
                              Constructor cons = gcmSpecClass.getConstructor(new Class[] { Integer.TYPE, byte[].class });

                              return cons.newInstance(tagSize, nonce);
                          }
                          catch (NoSuchMethodException e)
                          {
                              throw new IllegalStateException("no matching constructor: " + e.getMessage());
                          }
                          catch (Exception e)
                          {
                              throw new IllegalStateException("constructor failed" + e.getMessage());
                          }
                      }
                  });
              }
              catch (IllegalStateException e) {
        // ignore
              }
    }
    return AEADParameterSpec(nonce, tagSize)
    }

    public func run(): Any {
    try                          {
                              Constructor cons = gcmSpecClass.getConstructor(new Class[] { Integer.TYPE, byte[].class });

                              return cons.newInstance(tagSize, nonce);
                          }
    catch (NoSuchMethodException e)                          {
                              throw new IllegalStateException("no matching constructor: " + e.getMessage());
                          }
    catch (Exception e)                          {
                              throw new IllegalStateException("constructor failed" + e.getMessage());
                          }
    }

}