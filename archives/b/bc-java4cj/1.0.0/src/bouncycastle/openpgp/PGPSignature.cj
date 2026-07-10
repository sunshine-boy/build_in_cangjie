// PGPSignature.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSignature
// 模块: bouncycastle::openpgp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERSequence
use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::SignaturePacket
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::TrustPacket
use bouncycastle::bcpg::UserAttributeSubpacket
use bouncycastle::openpgp::operator::PGPContentVerifier
use bouncycastle::openpgp::operator::PGPContentVerifierBuilder
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::collection
use std::io

class PGPSignature {

    public func getVersion(): Int64 {
    return sigPck.getVersion()
    }

    public func getKeyAlgorithm(): Int64 {
    return sigPck.getKeyAlgorithm()
    }

    public func getHashAlgorithm(): Int64 {
    return sigPck.getHashAlgorithm()
    }

    public func isCertification(): Bool {
    return isCertification(getSignatureType())
    }

    public func init(verifierBuilderProvider: PGPContentVerifierBuilderProvider, pubKey: PGPPublicKey) {
    let verifierBuilder: PGPContentVerifierBuilder = verifierBuilderProvider[sigPck.getKeyAlgorithm(], sigPck.getHashAlgorithm())
    verifier = verifierBuilder.build(pubKey)
    lastb = 0
    sigOut = verifier.getOutputStream()
    }

    public func update(b: Int8) {
    if (signatureType == PGPSignature.CANONICAL_TEXT_DOCUMENT)        {
            if (b == '\r')
            {
                byteUpdate((byte)'\r');
                byteUpdate((byte)'\n');
            }
            else if (b == '\n')
            {
                if (lastb != '\r')
                {
                    byteUpdate((byte)'\r');
                    byteUpdate((byte)'\n');
                }
            }
            else
            {
                byteUpdate(b) {
        ;
            }

            lastb = b
    }
    else        {
            byteUpdate(b);
        }
    }

    public func byteUpdate(b: Int8) {
    try        {
            sigOut.write(b);
        }
    catch (IOException e)        {
            throw new PGPRuntimeOperationException(e.getMessage(), e);
        }
    }

    public func blockUpdate(block: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sigOut.write(block, off, len);
        }
    catch (IOException e)        {
            throw new PGPRuntimeOperationException(e.getMessage(), e);
        }
    }

    public func verify(): Bool {
    try        {
            sigOut.write(this.getSignatureTrailer());

            sigOut.close();
        }
    catch (IOException e)        {
            throw new PGPException(e.getMessage(), e);
        }
    return verifier.verify(this.getSignature())
    }

    public func updateWithIdData(header: Int64, idBytes: Array<Int8>) {
    this.update((byte)header)
    this.update((byte)(idBytes.size >> 24))
    this.update((byte)(idBytes.size >> 16))
    this.update((byte)(idBytes.size >> 8))
    this.update((byte)(idBytes.size))
    this.update(idBytes)
    }

    public func updateWithPublicKey(key: PGPPublicKey) {
    let keyBytes: Array<Int8> = getEncodedPublicKey(key)
    this.update((byte)0x99)
    this.update((byte)(keyBytes.size >> 8))
    this.update((byte)(keyBytes.size))
    this.update(keyBytes)
    }

    public func verifyCertification(userAttributes: PGPUserAttributeSubpacketVector, key: PGPPublicKey): Bool {
    if (verifier == null)        {
            throw new PGPException("PGPSignature not initialised - call init().") {
    }
    updateWithPublicKey(key)
    //
    //
    // hash in the userAttributes
    //
    tributes      //        try        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            UserAttributeSubpacket[] packets = userAttributes.toSubpacketArray();
            for (int i = 0; i != packets.size; i++)
            {
                packets[i].encode(bOut);
            }
            updateWithIdData(0xd1, bOut.toByteArray());
        }
    catch (IOException e)        {
            throw new PGPException("cannot encode subpacket array", e);
        }
    addTrailer()
    return verifier.verify(this.getSignature())
    }

    public func addTrailer() {
    try        {
            sigOut.write(sigPck.getSignatureTrailer());

            sigOut.close();
        }
    catch (IOException e)        {
            throw new PGPRuntimeOperationException(e.getMessage(), e);
        }
    }

    public func getSignatureType(): Int64 {
    return sigPck.getSignatureType()
    }

    public func getKeyID(): Int64 {
    return sigPck.getKeyID()
    }

    public func getCreationTime(): Date {
    return new Date(sigPck.getCreationTime())
    }

    public func getSignatureTrailer(): Array<Int8> {
    return sigPck.getSignatureTrailer()
    }

    public func hasSubpackets(): Bool {
    return sigPck.getHashedSubPackets() != null || sigPck.getUnhashedSubPackets() != null
    }

    public func getHashedSubPackets(): PGPSignatureSubpacketVector {
    return createSubpacketVector(sigPck.getHashedSubPackets())
    }

    public func getUnhashedSubPackets(): PGPSignatureSubpacketVector {
    return createSubpacketVector(sigPck.getUnhashedSubPackets())
    }

    public func createSubpacketVector(pcks: Array<SignatureSubpacket>): PGPSignatureSubpacketVector {
    if (pcks != null)        {
            return new PGPSignatureSubpacketVector(pcks) {
    }
    return null
    }

    public func getSignature(): Array<Int8> {
    let sigValues: Array<MPInteger> = sigPck.getSignature()
    var signature: Array<Int8>
    if (sigValues != null)        {
            if (sigValues.size == 1)    // an RSA signature
            {
                signature = BigIntegers.asUnsignedByteArray(sigValues[0].getValue());
            }
            else
            {
                try
                {
                    ASN1EncodableVector v = new ASN1EncodableVector();
                    v.append(new ASN1Integer(sigValues[0].getValue()));
                    v.append(new ASN1Integer(sigValues[1].getValue()));

                    signature = new DERSequence(v).getEncoded();
                }
                catch (IOException e)
                {
                    throw new PGPException("exception encoding DSA sig.", e) {
        ;
                }
            }
    }
    else        {
            signature = sigPck.getSignatureBytes();
        }
    return signature
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    encode(outStream, false)
    }

    public func getEncodedPublicKey(pubKey: PGPPublicKey): Array<Int8> {
    var keyBytes: Array<Int8>
    try        {
            keyBytes = pubKey.publicPk.getEncodedContents();
        }
    catch (IOException e)        {
            throw new PGPException("exception preparing key.", e);
        }
    return keyBytes
    }

}