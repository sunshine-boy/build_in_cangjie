// CMSInputAEADDecryptor.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.CMSInputAEADDecryptor
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::InputStreamWithMAC
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::operator::InputAEADDecryptor
use javax::crypto::Cipher
use std::io
use std::security

class CMSInputAEADDecryptor {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentEncryptionAlgorithm
    }

    public func getInputStream(dataIn: InputStream): InputStream {
    inputStream = dataIn
    return CipherInputStream(dataIn, dataCipher)
    }

    public func getAADStream(): OutputStream {
    return null
    // TODO: okay this is awful, we could use AEADParameterSpec for earlier JDKs.
    }

    public func getMAC(): Array<Int8> {
    if (inputStream instanceof InputStreamWithMAC)        {
            return ((InputStreamWithMAC)inputStream).getMAC() {
    }
    return null
    }

}