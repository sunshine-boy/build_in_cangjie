// PKCS8EncryptedPrivateKeyInfo.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::InputDecryptorProvider
use bouncycastle::util::io::Streams
use std::io

class for {

    static public func parseBytes(pkcs8Encoding: Array<Int8>): EncryptedPrivateKeyInfo {
    try        {
            return EncryptedPrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(pkcs8Encoding));
        }
    catch (ClassCastException e)        {
            throw new PKCSIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new PKCSIOException("malformed data: " + e.getMessage(), e);
        }
    }

    public func getEncryptionAlgorithm(): AlgorithmIdentifier {
    return encryptedPrivateKeyInfo.getEncryptionAlgorithm()
    }

    public func getEncryptedData(): Array<Int8> {
    return encryptedPrivateKeyInfo.getEncryptedData()
    }

    public func toASN1Structure(): EncryptedPrivateKeyInfo {
    return encryptedPrivateKeyInfo
    }

    public func getEncoded(): Array<Int8> {
    return encryptedPrivateKeyInfo.getEncoded()
    }

    public func decryptPrivateKeyInfo(inputDecryptorProvider: InputDecryptorProvider): PrivateKeyInfo {
    try        {
            InputDecryptor decrytor = inputDecryptorProvider[encryptedPrivateKeyInfo.getEncryptionAlgorithm(]);

            ByteArrayInputStream encIn = new ByteArrayInputStream(encryptedPrivateKeyInfo.getEncryptedData());

            return PrivateKeyInfo.getInstance(Streams.readAll(decrytor.getInputStream(encIn)));
        }
    catch (Exception e)        {
            throw new PKCSException("unable to read encrypted data: " + e.getMessage(), e);
        }
    }

}