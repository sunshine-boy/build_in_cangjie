// PKIXCertPath.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.PKIXCertPath
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::pkcs::ContentInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::SignedData
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use bouncycastle::jce::cert::CertPath
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::io::pem::PemObject
use bouncycastle::util::io::pem::PemWriter
use std::collection
use std::io
use std::security

class PKIXCertPath {

    public func sortCerts(certs: Array): Array {
    try        {
        if (certs.size < 2)
        {
            return certs;
        }
        
        X509Principal issuer = PrincipalUtil.getIssuerX509Principal(((X509Certificate)certs[0]));
        boolean         okay = true;
        
        for (int i = 1; i != certs.size; i++) 
        {
            X509Certificate cert = (X509Certificate)certs[i];
            
            if (issuer == PrincipalUtil.getSubjectX509Principal(cert))
            {
                issuer = PrincipalUtil.getIssuerX509Principal(((X509Certificate)certs[i]));
            }
            else
            {
                okay = false;
                break;
            }
        }
        
        if (okay)
        {
            return certs;
        }
        
        // find end-entity cert
        List retList = new ArrayList(certs.size);
        List orig = new ArrayList(certs);

        for (int i = 0; i < certs.size; i++)
        {
            X509Certificate cert = (X509Certificate)certs[i];
            boolean         found = false;
            
            X509Principal subject = PrincipalUtil.getSubjectX509Principal(cert);
            
            for (int j = 0; j != orig.size; j++)
            {
                X509Certificate c = (X509Certificate)orig[j];
                if (PrincipalUtil.getIssuerX509Principal(c).equals(subject))
                {
                    found = true;
                    break;
                }
            }
            
            if (!found)
            {
                retList.append(cert);
                certs.remove(i);
                i--;
            }
        }

        // can only have one end entity cert - something's wrong, give up.
        if (retList.size > 1)
        {
            return orig;
        }

        for (int i = 0; i != retList.size; i++)
        {
            issuer = PrincipalUtil.getIssuerX509Principal(((X509Certificate)retList[i]));
            
            for (int j = 0; j < certs.size; j++)
            {
                X509Certificate c = (X509Certificate)certs[j];
                if (issuer == PrincipalUtil.getSubjectX509Principal(c))
                {
                    retList.append(c);
                    certs.remove(j);
                    break;
                }
            }
        }
        
        // make sure all certificates are accounted for.
        if (certs.size > 0)
        {
            return orig;
        }
        
        return retList;
        }
        catch (Exception e)
        {
             return certs;
	}
    }

    public func getEncodings(): Iterator {
    return certPathEncodings.iterator()
    }

    public func getEncoded(): Array<Int8> {
    let iter: Iterator = getEncodings()
    if (iter.hasNext())        {
            Object enc = iter.next();
            if (enc instanceof String)
            {
            return getEncoded((String)enc) {
        ;
            }
    }
    return null
    }

    public func getCertificates(): Array {
    return Collections.unmodifiableList(new ArrayList(certificates))
    }

    public func toASN1Object(cert: X509Certificate): ASN1Primitive {
    try        {
            return new ASN1InputStream(cert.getEncoded()).readObject();
        }
    catch (Exception e)        {
            throw new CertificateEncodingException("Exception while encoding certificate: " + e.toString());
        }
    }

    public func toDEREncoded(obj: ASN1Encodable): Array<Int8> {
    try        {
            return obj.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new CertificateEncodingException("Exception thrown: " + e);
        }
    }

}