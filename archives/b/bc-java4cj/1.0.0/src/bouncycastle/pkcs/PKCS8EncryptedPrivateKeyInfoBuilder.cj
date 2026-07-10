// PKCS8EncryptedPrivateKeyInfoBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfoBuilder
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::operator::OutputEncryptor
use bouncycastle::util::Exceptions
use std::io

class for {

    public func build(encryptor: OutputEncryptor): PKCS8EncryptedPrivateKeyInfo {
    try        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            OutputStream cOut = encryptor.getOutputStream(bOut);

            cOut.write(privateKeyInfo.getEncoded());

            cOut.close();

            return new PKCS8EncryptedPrivateKeyInfo(new EncryptedPrivateKeyInfo(encryptor.getAlgorithmIdentifier(), bOut.toByteArray()));
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("cannot encode privateKeyInfo", e);
        }
    }

}