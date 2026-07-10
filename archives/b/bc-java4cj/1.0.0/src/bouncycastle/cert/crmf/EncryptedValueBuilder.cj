// EncryptedValueBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.EncryptedValueBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::crmf::EncryptedValue
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::KeyWrapper
use bouncycastle::operator::OperatorException
use bouncycastle::operator::OutputEncryptor
use bouncycastle::pkcs::PKCS8EncryptedPrivateKeyInfo
use bouncycastle::pkcs::PKCS8EncryptedPrivateKeyInfoBuilder
use bouncycastle::util::Strings
use std::io

class EncryptedValueBuilder {

    public func build(revocationPassphrase: Array<Rune>): EncryptedValue {
    return encryptData(padData(Strings.toUTF8ByteArray(revocationPassphrase)))
    }

    public func encryptData(data: Array<Int8>): EncryptedValue {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let eOut: OutputStream = encryptor.getOutputStream(bOut)
    try        {
            eOut.write(data);

            eOut.close();
        }
    catch (IOException e)        {
            throw new CRMFException("cannot process data: " + e.getMessage(), e);
        }
    var intendedAlg: AlgorithmIdentifier? = null
    let symmAlg: AlgorithmIdentifier = encryptor.getAlgorithmIdentifier()
    var encSymmKey: DERBitString
    try        {
            wrapper.generateWrappedKey(encryptor.getKey());
            encSymmKey = new DERBitString(wrapper.generateWrappedKey(encryptor.getKey()));
        }
    catch (OperatorException e)        {
            throw new CRMFException("cannot wrap key: " + e.getMessage(), e);
        }
    let keyAlg: AlgorithmIdentifier = wrapper.getAlgorithmIdentifier()
    var valueHint: ASN1OctetString? = null
    let encValue: DERBitString = new DERBitString(bOut.toByteArray())
    return EncryptedValue(intendedAlg, symmAlg, encSymmKey, keyAlg, valueHint, encValue)
    }

    public func padData(data: Array<Int8>): Array<Int8> {
    if (padder != null)        {
            return padder.getPaddedData(data) {
    }
    return data
    }

}