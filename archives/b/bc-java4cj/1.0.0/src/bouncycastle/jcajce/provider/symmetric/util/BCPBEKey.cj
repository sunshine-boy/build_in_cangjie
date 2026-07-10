// BCPBEKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BCPBEKey
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use javax::crypto::interfaces::PBEKey
use javax::crypto::spec::PBEKeySpec
use javax::security::auth::Destroyable

interface BCPBEKey {

    public func getAlgorithm(): String {
    checkDestroyed(this)
    return algorithm
    }

    public func getFormat(): String {
    return "RAW"
    }

    public func getEncoded(): Array<Int8> {
    checkDestroyed(this)
    if (param != null)        {
            KeyParameter    kParam;
            
            if (param instanceof ParametersWithIV)
            {
                kParam = (KeyParameter)((ParametersWithIV)param).getParameters();
            }
            else
            {
                kParam = (KeyParameter)param;
            }
            
            return kParam.getKey() {
    }
    else        {
            if (type == PBE.PKCS12)
            {
                return PBEParametersGenerator.PKCS12PasswordToBytes(password);
            }
            else if (type == PBE.PKCS5S2_UTF8)
            {
                return PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(password);
            }
            else
            {   
                return PBEParametersGenerator.PKCS5PasswordToBytes(password);
            }
        }
    }

    public func getIvSize(): Int64 {
    checkDestroyed(this)
    return ivSize
    }

    public func getParam(): CipherParameters {
    checkDestroyed(this)
    return param
    }

    public func getPassword(): Array<Rune> {
    checkDestroyed(this)
    if (password == null)        {
            throw new IllegalStateException("no password available") {
    }
    return Arrays.clone(password)
    }

    public func getSalt(): Array<Int8> {
    checkDestroyed(this)
    return Arrays.clone(salt)
    }

    public func getIterationCount(): Int64 {
    checkDestroyed(this)
    return iterationCount
    }

    public func getOID(): ASN1ObjectIdentifier {
    checkDestroyed(this)
    return oid
    }

    public func setTryWrongPKCS12Zero(tryWrong: Bool) {
    this.tryWrong = tryWrong
    }

    public func destroy() {
    if (!hasBeenDestroyed.getAndSet(true))        {
            if (password != null)
            {
                password.fill((char)0);
            }
            if (salt != null)
            {
                salt.fill((byte)0) {
        ;
            }
    }
    }

    public func isDestroyed(): Bool {
    return hasBeenDestroyed.get()
    }

    public func set(value: Bool) {
    this.value = value
    }

    public func getAndSet(value: Bool): Bool {
    let tmp: Bool = this.value
    this.value = value
    return tmp
    }

    public func get(): Bool {
    return this.value
    }

}