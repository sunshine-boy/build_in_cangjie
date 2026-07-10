// EncryptedPrivateKeyInfo.cj — 自动翻译
// 源: javax.crypto.EncryptedPrivateKeyInfo
// 模块: javax::crypto

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io
use std::security

class implements {

    public func getAlgName(): String {
    return infoObj.getEncryptionAlgorithm().getAlgorithm().getId()
    }

    public func getParameters(): AlgorithmParameters {
    let ap: AlgorithmParameters = AlgorithmParameters.getInstance(this.getAlgName())
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let dOut: ASN1OutputStream = ASN1OutputStream.create(bOut, ASN1Encoding.DER)
    try        {
            dOut.writeObject(infoObj.getEncryptionAlgorithm().getParameters());
            dOut.close();

            ap.init(bOut.toByteArray());
        }
    catch (IOException e)        {
            throw new NoSuchAlgorithmException("unable to parse parameters");
        }
    return ap
    }

    public func getAlgParameters(): AlgorithmParameters {
    return algP
    }

    public func getEncryptedData(): Array<Int8> {
    return infoObj.getEncryptedData()
    }

    public func getKeySpec(c: Cipher): PKCS8EncodedKeySpec {
    try        {
            return new PKCS8EncodedKeySpec(c.doFinal(this.getEncryptedData()));
        }
    catch (Exception e)        {
            throw new InvalidKeySpecException("can't get keySpec: " + e.toString());
        }
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let dOut: ASN1OutputStream = ASN1OutputStream.create(bOut, ASN1Encoding.DER)
    dOut.writeObject(infoObj)
    dOut.close()
    return bOut.toByteArray()
    }

}