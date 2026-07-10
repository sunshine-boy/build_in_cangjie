// JournaledAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.JournaledAlgorithm
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Encodable
use bouncycastle::util::io::Streams
use std::io
use std::security

class can {

    public func initFromEncoding(encoding: Array<Int8>, random: SecureRandom) {
    let seq: ASN1Sequence = ASN1Sequence.getInstance(encoding)
    this.algID = AlgorithmIdentifier.getInstance(seq.getObjectAt(0))
    this.journaling = new JournalingSecureRandom(ASN1OctetString.getInstance(seq.getObjectAt(1)).getOctets(), random)
    }

    public func getJournalingSecureRandom(): JournalingSecureRandom {
    return journaling
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algID
    }

    public func storeState(tempfile: File) {
    if (tempfile == null)        {
            throw new NullPointerException("file for storage is null in JournaledAlgorithm") {
    }
    // Extract key information in byte[] form
    te[] form        FileOutputStream fOut = new FileOutputStream(tempfile)
    try        {
            storeState(fOut);
        }
    finally        {
            fOut.close();
        }
    }

    static public func getState(stateIn: InputStream, random: SecureRandom): JournaledAlgorithm {
    if (stateIn == null)        {
            throw new NullPointerException("stream for loading is null in JournaledAlgorithm") {
    }
    let fIn: InputStream = BufferedInputStream(stateIn)
    try        {
            return new JournaledAlgorithm(Streams.readAll(fIn), random);
        }
    finally        {
            fIn.close();
        }
    }

    public func getEncoded(): Array<Int8> {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(algID)
    v.append(new DEROctetString(journaling.getFullTranscript()))
    return new DERSequence(v).getEncoded()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    initFromEncoding((byte[])in.readObject(), CryptoServicesRegistrar.getSecureRandom())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(getEncoded())
    }

}