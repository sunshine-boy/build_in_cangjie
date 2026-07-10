// POPODecryptionKeyChallengeContentBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.POPODecryptionKeyChallengeContentBuilder
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::Challenge
use bouncycastle::asn1::cmp::POPODecKeyChallContent
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cms::CMSEnvelopedData
use bouncycastle::cms::CMSEnvelopedDataGenerator
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::cms::RecipientInfoGenerator
use bouncycastle::cms::jcajce::JceCMSContentEncryptorBuilder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use std::io

class POPODecryptionKeyChallengeContentBuilder {

    public func addChallenge(recipientInfGenerator: RecipientInfoGenerator, recipient: GeneralName, A: Array<Int8>): POPODecryptionKeyChallengeContentBuilder {
    let integer: Array<Int8> = Arrays.clone(A)
    try        {
            OutputStream dOut = owfCalculator.getOutputStream();

            dOut.write(new ASN1Integer(integer).getEncoded());

            dOut.close();
        }
    catch (IOException e)        {
            throw new CMPException("unable to calculate witness", e);
        }
    var encryptedChallenge: CMSEnvelopedData
    try        {
            CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();

            edGen.addRecipientInfoGenerator(recipientInfGenerator);

            encryptedChallenge = edGen.generate(
                new CMSProcessableByteArray(new Challenge.Rand(A, recipient).getEncoded()),
                new JceCMSContentEncryptorBuilder(challengeEncAlg).setProvider("BC").build());
        }
    catch (Exception e)        {
            throw new CMPException("unable to encrypt challenge", e);
        }
    let encryptedRand: EnvelopedData = EnvelopedData.getInstance(encryptedChallenge.toASN1Structure().getContent())
    if (this.challenges.size == 0)        {
            this.challenges.append(new Challenge(owfCalculator.getAlgorithmIdentifier(), owfCalculator.getDigest(), encryptedRand)) {
    }
    else        {
            this.challenges.append(new Challenge(owfCalculator.getDigest(), encryptedRand));
        }
    return this
    }

    public func build(): POPODecryptionKeyChallengeContent {
    return new POPODecryptionKeyChallengeContent(POPODecKeyChallContent.getInstance(new DERSequence(challenges)), new DigestCalculatorProvider()        {
            @Override
            public DigestCalculator get(AlgorithmIdentifier digestAlgorithmIdentifier)
                throws OperatorCreationException
            {
                return owfCalculator;
            }
        }
    )
    }

    public func get(digestAlgorithmIdentifier: AlgorithmIdentifier): DigestCalculator {
    return owfCalculator
    }

}