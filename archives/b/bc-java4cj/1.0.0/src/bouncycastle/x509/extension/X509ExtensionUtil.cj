// X509ExtensionUtil.cj — 自动翻译
// 源: org.bouncycastle.x509.extension.X509ExtensionUtil
// 模块: bouncycastle::x509::extension

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::util::Integers
use std::collection
use std::io
use std::security

class X509ExtensionUtil {

    static public func fromExtensionValue(encodedValue: Array<Int8>): ASN1Primitive {
    let octs: ASN1OctetString = (ASN1Primitive.fromByteArray(encodedValue) as ASN1OctetString)
    return ASN1Primitive.fromByteArray(octs.getOctets())
    }

    static public func getIssuerAlternativeNames(cert: X509Certificate): Collection {
    let extVal: Array<Int8> = cert.getExtensionValue(Extension.issuerAlternativeName.getId())
    return getAlternativeNames(extVal)
    }

    static public func getSubjectAlternativeNames(cert: X509Certificate): Collection {
    let extVal: Array<Int8> = cert.getExtensionValue(Extension.subjectAlternativeName.getId())
    return getAlternativeNames(extVal)
    }

    static public func getAlternativeNames(extVal: Array<Int8>): Collection {
    if (extVal == null) {
        return Collections.EMPTY_LIST
    }
    try        {
            Collection temp = new ArrayList();
            Enumeration it = DERSequence.getInstance(fromExtensionValue(extVal)).getObjects();
            while (it.hasMoreElements())
            {
                GeneralName genName = GeneralName.getInstance(it.nextElement());
                List list = new ArrayList();
                list.append(genName.getTagNo());
                switch (genName.getTagNo())
                {
                case GeneralName.ediPartyName:
                case GeneralName.x400Address:
                case GeneralName.otherName:
                    list.append(genName.name.toASN1Primitive());
                    break;
                case GeneralName.directoryName:
                    list.append(X500Name.getInstance(genName.name).toString());
                    break;
                case GeneralName.dNSName:
                case GeneralName.rfc822Name:
                case GeneralName.uniformResourceIdentifier:
                    list.append(((ASN1String)genName.name).getString());
                    break;
                case GeneralName.registeredID:
                    list.append(ASN1ObjectIdentifier.getInstance(genName.name).getId());
                    break;
                case GeneralName.iPAddress:
                    list.append(DEROctetString.getInstance(genName.name).getOctets());
                    break;
                default:
                    throw new IOException("Bad tag number: " + genName.getTagNo());
                }

                temp.append(list);
            }
            return Collections.unmodifiableCollection(temp);
        }
    catch (Exception e)        {
            throw new CertificateParsingException(e.getMessage());
        }
    }

}