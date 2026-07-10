// EncryptedValueParser.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.EncryptedValueParser
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::crmf::EncryptedValue
use bouncycastle::asn1::x509::Certificate
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::InputDecryptor
use bouncycastle::util::Strings
use bouncycastle::util::io::Streams
use std::io

class EncryptedValueParser {

    public func decryptValue(decGen: ValueDecryptorGenerator): Array<Int8> {
    if (value.getIntendedAlg() != null)        {
            throw new IllegalStateException("unsupported operation") {
    }
    if (value.getValueHint() != null)        {
            throw new IllegalStateException("unsupported operation") {
    }
    let decryptor: InputDecryptor = decGen.getValueDecryptor(value.getKeyAlg(),            value.getSymmAlg(), value.getEncSymmKey().getBytes())
    let dataIn: InputStream = decryptor.getInputStream(new ByteArrayInputStream(            value.getEncValue().getBytes()))
    try        {
            byte[] data = Streams.readAll(dataIn);

            if (padder != null)
            {
                return padder.getUnpaddedData(data);
            }
            
            return data;
        }
    catch (IOException e)        {
            throw new CRMFException("Cannot parse decrypted data: " + e.getMessage(), e);
        }
    }

    public func readCertificateHolder(decGen: ValueDecryptorGenerator): X509CertificateHolder {
    return new X509CertificateHolder(Certificate.getInstance(decryptValue(decGen)))
    }

    public func readPassphrase(decGen: ValueDecryptorGenerator): Array<Rune> {
    return Strings.fromUTF8ByteArray(decryptValue(decGen)).toCharArray()
    }

}