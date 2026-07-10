// TrustedAuthority.cj — 自动翻译
// 源: org.bouncycastle.tls.TrustedAuthority
// 模块: bouncycastle::tls

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Arrays
use std::io

class TrustedAuthority {

    public func getIdentifierType(): Int16 {
    return identifierType
    }

    public func getIdentifier(): Any {
    return identifier
    }

    public func getCertSHA1Hash(): Array<Int8> {
    return Arrays.clone((byte[])identifier)
    }

    public func getKeySHA1Hash(): Array<Int8> {
    return Arrays.clone((byte[])identifier)
    }

    public func getX509Name(): X500Name {
    checkCorrectType(IdentifierType.x509_name)
    return (identifier as X500Name)
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(identifierType, output)
    match (identifierType)        {
        case IdentifierType.cert_sha1_hash:
        case IdentifierType.key_sha1_hash:
        {
            byte[] sha1Hash = (byte[])identifier;
            output.write(sha1Hash);
            break;
        }
        case IdentifierType.pre_agreed:
        {
            break;
        }
        case IdentifierType.x509_name:
        {
            X500Name dn = (X500Name)identifier;
            byte[] derEncoding = dn.getEncoded(ASN1Encoding.DER);
            TlsUtils.writeOpaque16(derEncoding, output);
            break;
        }
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func parse(input: InputStream): TrustedAuthority {
    let identifier_type: Int16 = TlsUtils.readUint8(input)
    var identifier: Any
    match (identifier_type)        {
        case IdentifierType.cert_sha1_hash:
        case IdentifierType.key_sha1_hash:
        {
            identifier = TlsUtils.readFully(20, input);
            break;
        }
        case IdentifierType.pre_agreed:
        {
            identifier = null;
            break;
        }
        case IdentifierType.x509_name:
        {
            byte[] derEncoding = TlsUtils.readOpaque16(input, 1);
            ASN1Primitive asn1 = TlsUtils.readASN1Object(derEncoding);
            X500Name x500Name = X500Name.getInstance(asn1);
            TlsUtils.requireDEREncoding(x500Name, derEncoding);
            identifier = x500Name;
            break;
        }
        default:
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return TrustedAuthority(identifier_type, identifier)
    }

    public func checkCorrectType(expectedIdentifierType: Int16) {
    if (this.identifierType != expectedIdentifierType            || !isCorrectType(expectedIdentifierType, this.identifier))        {
            throw new IllegalStateException("TrustedAuthority is not of type " + IdentifierType.getName(expectedIdentifierType)) {
    }
    }

    static public func isCorrectType(identifierType: Int16, identifier: Any): Bool {
    match (identifierType)        {
        case IdentifierType.cert_sha1_hash:
        case IdentifierType.key_sha1_hash:
            return isSHA1Hash(identifier);
        case IdentifierType.pre_agreed:
            return identifier == null;
        case IdentifierType.x509_name:
            return identifier instanceof X500Name;
        default:
            throw new IllegalArgumentException("'identifierType' is an unsupported IdentifierType") {
    }
    }

    static public func isSHA1Hash(identifier: Any): Bool {
    return identifier instanceof byte[] && ((byte[])identifier).length == 20
    }

}