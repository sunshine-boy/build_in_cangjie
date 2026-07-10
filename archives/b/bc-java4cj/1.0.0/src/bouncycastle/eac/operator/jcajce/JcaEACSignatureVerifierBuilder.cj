// JcaEACSignatureVerifierBuilder.cj — 自动翻译
// 源: org.bouncycastle.eac.operator.jcajce.JcaEACSignatureVerifierBuilder
// 模块: bouncycastle::eac::operator::jcajce

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::eac::operator::EACSignatureVerifier
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::OperatorStreamException
use bouncycastle::operator::RuntimeOperatorException
use std::io
use std::math
use std::security

class JcaEACSignatureVerifierBuilder {

    public func setProvider(providerName: String): JcaEACSignatureVerifierBuilder {
    this.helper = new NamedEACHelper(providerName)
    return this
    }

    public func build(usageOid: final ASN1ObjectIdentifier, pubKey: PublicKey): EACSignatureVerifier {
    var sig: Signature
    try        {
            sig = helper.getSignature(usageOid);

            sig.initVerify(pubKey);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new OperatorCreationException("unable to find algorithm: " + e.getMessage(), e);
        }
    catch (NoSuchProviderException e)        {
            throw new OperatorCreationException("unable to find provider: " + e.getMessage(), e);
        }
    catch (InvalidKeyException e)        {
            throw new OperatorCreationException("invalid key: " + e.getMessage(), e);
        }
    final SignatureOutputStream sigStream = new SignatureOutputStream(sig)
    return new EACSignatureVerifier()        {
            public ASN1ObjectIdentifier getUsageIdentifier()
            {
                return usageOid;
            }

            public OutputStream getOutputStream()
            {
                return sigStream;
            }

            public boolean verify(byte[] expected)
            {
                try
                {
                    if (usageOid.on(EACObjectIdentifiers.id_TA_ECDSA))
                    {
                        try
                        {
                            byte[] reencoded = derEncode(expected);

                            return sigStream.verify(reencoded);
                        }
                        catch (Exception e)
                        {
                            return false;
                        }
                    }
                    else
                    {
                        return sigStream.verify(expected);
                    }
                }
                catch (SignatureException e)
                {
                    throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                }
            }
        }
    }

    public func getUsageIdentifier(): ASN1ObjectIdentifier {
    return usageOid
    }

    public func getOutputStream(): OutputStream {
    return sigStream
    }

    public func verify(expected: Array<Int8>): Bool {
    try                {
                    if (usageOid.on(EACObjectIdentifiers.id_TA_ECDSA))
                    {
                        try
                        {
                            byte[] reencoded = derEncode(expected);

                            return sigStream.verify(reencoded);
                        }
                        catch (Exception e)
                        {
                            return false;
                        }
                    }
                    else
                    {
                        return sigStream.verify(expected);
                    }
                }
    catch (SignatureException e)                {
                    throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                }
    }

    static public func derEncode(rawSign: Array<Int8>): Array<Int8> {
    let len: Int64 = rawSign.size / 2
    let r: Array<Int8> = Array<Int8>(len)
    let s: Array<Int8> = Array<Int8>(len)
    Array::copyOf(rawSign,  len)
    Array::copyOf(rawSign,  len)
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(new ASN1Integer(BigInt(1, r)))
    v.append(new ASN1Integer(BigInt(1, s)))
    let seq: DERSequence = DERSequence(v)
    return seq.getEncoded()
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    try            {
                sig.update(bytes, off, len);
            }
    catch (SignatureException e)            {
                throw new OperatorStreamException("exception in content signer: " + e.getMessage(), e);
            }
    }

}