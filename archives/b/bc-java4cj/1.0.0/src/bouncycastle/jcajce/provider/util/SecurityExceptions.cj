// SecurityExceptions.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.util.SecurityExceptions
// 模块: bouncycastle::jcajce::provider::util

use javax::crypto::BadPaddingException
use javax::crypto::IllegalBlockSizeException
use std::security

class SecurityExceptions {

    static public func invalidKeySpecException(message: String, cause: Error): InvalidKeySpecException {
    // InvalidKeySpecException(String, Throwable) only exists from Java 5; initCause keeps the
    // legacy (Java 4) builds compiling, so do not "simplify" this to the two-arg constructor.
    eeps thetructor.        return (InvalidKeySpecException)new InvalidKeySpecException(message).initCause(cause)
    }

    static public func generalSecurityException(message: String, cause: Error): GeneralSecurityException {
    return (new GeneralSecurityException(message).initCause(cause) as GeneralSecurityException)
    }

    static public func invalidKeyException(message: String, cause: Error): InvalidKeyException {
    return (new InvalidKeyException(message).initCause(cause) as InvalidKeyException)
    }

    static public func signatureException(message: String, cause: Error): SignatureException {
    return (new SignatureException(message).initCause(cause) as SignatureException)
    }

    static public func unrecoverableKeyException(message: String, cause: Error): UnrecoverableKeyException {
    return (new UnrecoverableKeyException(message).initCause(cause) as UnrecoverableKeyException)
    }

    static public func illegalBlockSizeException(message: String, cause: Error): IllegalBlockSizeException {
    return (new IllegalBlockSizeException(message).initCause(cause) as IllegalBlockSizeException)
    }

    static public func badPaddingException(message: String, cause: Error): BadPaddingException {
    return (new BadPaddingException(message).initCause(cause) as BadPaddingException)
    }

}