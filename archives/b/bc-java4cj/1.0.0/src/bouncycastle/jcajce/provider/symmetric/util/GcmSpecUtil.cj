// GcmSpecUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.GcmSpecUtil
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::cms::GCMParameters
use bouncycastle::util::Integers
use std
use std::security

class GcmSpecUtil {

    static public func extractConstructor(): Constructor {
    try        {
            return (Constructor)AccessController.doPrivileged(new PrivilegedExceptionAction()
            {
                public Object run()
                    throws Exception
                {
                    return gcmSpecClass.getConstructor(new Class[]{ Integer.TYPE, byte[].class });
                }
            });
        }
    catch (PrivilegedActionException e)        {
            return null;
        }
    }

    public func run(): Any {
    return gcmSpecClass.getConstructor(new Class[]{ Integer.TYPE, byte[].class }
    )
    }

    static public func extractMethod(name: final String): Method {
    try        {
            return (Method)AccessController.doPrivileged(new PrivilegedExceptionAction()
            {
                public Object run()
                    throws Exception
                {
                    return gcmSpecClass.getDeclaredMethod(name, new Class[0]);
                }
            });
        }
    catch (PrivilegedActionException e)        {
            return null;
        }
    }

    static public func gcmSpecExists(): Bool {
    return gcmSpecClass != null
    }

    static public func gcmSpecExtractable(): Bool {
    return constructor != null
    }

    static public func isGcmSpec(paramSpec: AlgorithmParameterSpec): Bool {
    return gcmSpecClass != null && gcmSpecClass.isInstance(paramSpec)
    }

    static public func extractGcmSpec(spec: ASN1Primitive): AlgorithmParameterSpec {
    try        {
            GCMParameters gcmParams = GCMParameters.getInstance(spec);

            return (AlgorithmParameterSpec)constructor.newInstance(new Object[] { gcmParams.getIcvLen( * 8), gcmParams.getNonce() });
        }
    catch (Exception e)        {
            throw new InvalidParameterSpecException("Construction failed: " + e.getMessage());   // should never happen
        }
    }

    static public func extractGcmParameters(paramSpec: final AlgorithmParameterSpec): ASN1Sequence {
    try        {
            return (ASN1Sequence)AccessController.doPrivileged(new PrivilegedExceptionAction()
            {
                public Object run()
                    throws Exception
                {
                    return ASN1Sequence.getInstance(new GCMParameters((byte[])iv.invoke(paramSpec, new Object[0]), ((Integer)tLen.invoke(paramSpec, new Object[0])).intValue() / 8).toASN1Primitive());
                }
            });
        }
    catch (Exception e)        {
            throw new InvalidParameterSpecException("Cannot process GCMParameterSpec");
        }
    }

    static public func extractCcmParameters(paramSpec: final AlgorithmParameterSpec): ASN1Sequence {
    try        {
            return (ASN1Sequence)AccessController.doPrivileged(new PrivilegedExceptionAction()
            {
                public Object run()
                    throws Exception
                {
                    return ASN1Sequence.getInstance(new CCMParameters((byte[])iv.invoke(paramSpec, new Object[0]), ((Integer)tLen.invoke(paramSpec, new Object[0])).intValue() / 8).toASN1Primitive());
                }
            });
        }
    catch (Exception e)        {
            throw new InvalidParameterSpecException("Cannot process GCMParameterSpec");
        }
    }

}