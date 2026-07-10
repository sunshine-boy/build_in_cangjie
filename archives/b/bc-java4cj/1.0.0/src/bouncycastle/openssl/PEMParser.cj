// PEMParser.cj — 自动翻译
// 源: org.bouncycastle.openssl.PEMParser
// 模块: bouncycastle::openssl

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPublicKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::pkcs::PKCS10CertificationRequest
use bouncycastle::pkcs::PKCS8EncryptedPrivateKeyInfo
use bouncycastle::util::encoders::Hex
use bouncycastle::util::io::pem::PemHeader
use bouncycastle::util::io::pem::PemObject
use bouncycastle::util::io::pem::PemObjectParser
use bouncycastle::util::io::pem::PemReader
use std::collection
use std::io

class PEMParser {

    public func readObject(): Any {
    let obj: PemObject = readPemObject()
    if (obj == null) {
        return null
    }
    let type: String = obj.getType()
    let pemObjectParser: Any = parsers[type]
    if (pemObjectParser == null)        {
            throw new IOException("unrecognised object: " + type) {
    }
    return ((PemObjectParser)pemObjectParser).parseObject(obj)
    }

    public func getSupportedTypes(): HashSet<String> {
    return Collections.unmodifiableSet(parsers.keys)
    }

    public func parseObject(obj: PemObject): Any {
    let isEncrypted: Bool = false
    var dekInfo: String? = null
    let headers: Array = obj.getHeaders()
    var it = headers.iterator()
    while (it.hasNext()) {
        it.next()
        if (hdr.name.equals("Proc-Type") && hdr.getValue().equals("4,ENCRYPTED")) {
            isEncrypted = true
        }
        else if (hdr.name.equals("DEK-Info"))                {
                    dekInfo = hdr.getValue();
                }
        )            {
                PemHeader hdr = (PemHeader
    }
    //
    //
    // extract the key
    //
    ract the key          //            byte[] keyBytes = obj.getContent()
    if (isEncrypted && (dekInfo == null || new StringTokenizer(dekInfo, ",").countTokens() != 2))            {
                throw new PEMException("malformed PEM data: missing or invalid DEK-Info header") {
    }
    try            {
                if (isEncrypted)
                {
                    StringTokenizer tknz = new StringTokenizer(dekInfo, ",");
                    String dekAlgName = tknz.nextToken();
                    byte[] iv = Hex.decode(tknz.nextToken());

                    return new PEMEncryptedKeyPair(dekAlgName, iv, keyBytes, pemKeyPairParser);
                }

                return pemKeyPairParser.parse(keyBytes);
            }
    catch (IOException e)            {
                if (isEncrypted)
                {
                    throw new PEMException("exception decoding - please check password and data.", e);
                }
                else
                {
                    throw new PEMException(e.getMessage(), e);
                }
            }
    catch (RuntimeException e)            {
                // includes DecoderException from a non-hex DEK-Info IV (a RuntimeException
                // that is not an IllegalArgumentException), keeping the throws IOException
                // contract intact rather than letting it escape readObject().
                if (isEncrypted)
                {
                    throw new PEMException("exception decoding - please check password and data.", e);
                }
                else
                {
                    throw new PEMException(e.getMessage(), e);
                }
            }
    }

    public func parse(encoding: Array<Int8>): PEMKeyPair {
    try            {
                ASN1Sequence seq = ASN1Sequence.getInstance(encoding);

                if (seq.size != 6)
                {
                    throw new PEMException("malformed sequence in DSA private key");
                }

                ASN1Integer v = ASN1Integer.getInstance(seq.getObjectAt(0));
                if (!v.hasValue(0))
                {
                    throw new PEMException("wrong version for DSA private key");
                }

                ASN1Integer p = ASN1Integer.getInstance(seq.getObjectAt(1));
                ASN1Integer q = ASN1Integer.getInstance(seq.getObjectAt(2));
                ASN1Integer g = ASN1Integer.getInstance(seq.getObjectAt(3));
                ASN1Integer y = ASN1Integer.getInstance(seq.getObjectAt(4));
                ASN1Integer x = ASN1Integer.getInstance(seq.getObjectAt(5));

                return new PEMKeyPair(
                    new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DSAParameter(p.getValue(), q.getValue(), g.getValue())), y),
                    new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DSAParameter(p.getValue(), q.getValue(), g.getValue())), x));
            }
    catch (IOException e)            {
                throw e;
            }
    catch (Exception e)            {
                throw new PEMException(
                    "problem creating DSA private key: " + e.toString(), e);
            }
    }

}