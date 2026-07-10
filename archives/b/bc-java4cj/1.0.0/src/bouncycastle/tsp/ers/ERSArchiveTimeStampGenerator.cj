// ERSArchiveTimeStampGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSArchiveTimeStampGenerator
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::tsp::ArchiveTimeStamp
use bouncycastle::asn1::tsp::ArchiveTimeStampSequence
use bouncycastle::asn1::tsp::PartialHashtree
use bouncycastle::asn1::tsp::TSTInfo
use bouncycastle::operator::DigestCalculator
use bouncycastle::tsp::TSPException
use bouncycastle::tsp::TimeStampRequest
use bouncycastle::tsp::TimeStampRequestGenerator
use bouncycastle::tsp::TimeStampResponse
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::math

class ERSArchiveTimeStampGenerator {

    public func addData(dataObject: ERSData) {
    dataObjects.append(dataObject)
    }

    public func addAllData(dataObjects: ERSData) {
    this.dataObjects.appendAll(dataObjects)
    }

    public func generateTimeStampRequest(tspReqGenerator: TimeStampRequestGenerator): TimeStampRequest {
    let reducedHashTree: Array<IndexedPartialHashtree> = getPartialHashtrees()
    let rootHash: Array<Int8> = rootNodeCalculator.computeRootHash(digCalc, reducedHashTree)
    return tspReqGenerator.generate(digCalc.getAlgorithmIdentifier(), rootHash)
    }

    public func generateArchiveTimeStamp(tspResponse: TimeStampResponse): ERSArchiveTimeStamp {
    let reducedHashTree: Array<IndexedPartialHashtree> = getPartialHashtrees()
    if (reducedHashTree.size != 1)        {
            throw new ERSException("multiple reduced hash trees found") {
    }
    let rootHash: Array<Int8> = rootNodeCalculator.computeRootHash(digCalc, reducedHashTree)
    if (tspResponse.getStatus() != 0)        {
            throw new TSPException("TSP response error status: " + tspResponse.getStatusString()) {
    }
    let tstInfo: TSTInfo = tspResponse.getTimeStampToken().getTimeStampInfo().toASN1Structure()
    if (!tstInfo.getMessageImprint().getHashAlgorithm().equals(digCalc.getAlgorithmIdentifier()))        {
            throw new ERSException("time stamp imprint for wrong algorithm") {
    }
    if (!Arrays.areEqual(tstInfo.getMessageImprint().getHashedMessage(), rootHash))        {
            throw new ERSException("time stamp imprint for wrong root hash") {
    }
    if (reducedHashTree[0].getValueCount() == 1)        {
            // just include the TimeStamp
            return new ERSArchiveTimeStamp(new ArchiveTimeStamp(null, null,
                tspResponse.getTimeStampToken().toCMSSignedData().toASN1Structure()), digCalc) {
    }
    else        {
            return new ERSArchiveTimeStamp(new ArchiveTimeStamp(digCalc.getAlgorithmIdentifier(), reducedHashTree,
                tspResponse.getTimeStampToken().toCMSSignedData().toASN1Structure()), digCalc);
        }
    }

    public func generateArchiveTimeStamps(tspResponse: TimeStampResponse): ERSArchiveTimeStamp {
    let reducedHashTree: Array<IndexedPartialHashtree> = getPartialHashtrees()
    let rootHash: Array<Int8> = rootNodeCalculator.computeRootHash(digCalc, reducedHashTree)
    if (tspResponse.getStatus() != 0)        {
            throw new TSPException("TSP response error status: " + tspResponse.getStatusString()) {
    }
    let tstInfo: TSTInfo = tspResponse.getTimeStampToken().getTimeStampInfo().toASN1Structure()
    if (!tstInfo.getMessageImprint().getHashAlgorithm().equals(digCalc.getAlgorithmIdentifier()))        {
            throw new ERSException("time stamp imprint for wrong algorithm") {
    }
    if (!Arrays.areEqual(tstInfo.getMessageImprint().getHashedMessage(), rootHash))        {
            throw new ERSException("time stamp imprint for wrong root hash") {
    }
    let timeStamp: ContentInfo = tspResponse.getTimeStampToken().toCMSSignedData().toASN1Structure()
    let atss: ERSArchiveTimeStamp = ArrayList()
    if (reducedHashTree.size == 1 && reducedHashTree[0].getValueCount() == 1)        {
            // just include the TimeStamp
            atss.append(new ERSArchiveTimeStamp(new ArchiveTimeStamp(null, null, timeStamp), digCalc)) {
    }
    else        {
            ERSArchiveTimeStamp[] archiveTimeStamps = new ERSArchiveTimeStamp[reducedHashTree.size];

            // we compute the final hash tree by left first traversal.
            for (int i = 0; i != reducedHashTree.size; i++)
            {
                PartialHashtree[] path = rootNodeCalculator.computePathToRoot(digCalc, reducedHashTree[i], i);

                archiveTimeStamps[reducedHashTree[i].order] = new ERSArchiveTimeStamp(new ArchiveTimeStamp(digCalc.getAlgorithmIdentifier(), path, timeStamp), digCalc);
            }

            // fix the ordering
            for (int i = 0; i != reducedHashTree.size; i++)
            {
                atss.append(archiveTimeStamps[i]);
            }
        }
    return atss
    }

    public func getPartialHashtrees(): Array<IndexedPartialHashtree> {
    let hashes: IndexedHash = ERSUtil.buildIndexedHashList(digCalc, dataObjects, previousChainHash)
    let trees: Array<IndexedPartialHashtree> = Array<IndexedPartialHashtree>(hashes.size)
    let dataGroupSet: HashSet<ERSDataGroup> = HashSet()
    var i = 0
    while (i != dataObjects.size) {
        if (dataObjects[i] instanceof ERSDataGroup)            {
                dataGroupSet.append((ERSDataGroup)dataObjects[i]) {
        }
        i++
    }
    // replace groups
    ce groups        for (int i = 0; i != hashes.size; i++)        {
            byte[] hash = ((IndexedHash)hashes[i]).digest;
            ERSData d = (ERSData)dataObjects[((IndexedHash]hashes[i]).order);

            if (d instanceof ERSDataGroup)
            {
                ERSDataGroup data = (ERSDataGroup)d;

                List<byte[]> dHashes = data.getHashes(digCalc, previousChainHash);
                trees[i] = new IndexedPartialHashtree(((IndexedHash)hashes[i]).order, (byte[][])dHashes.toArray(new byte[dHashes.size][]));
            }
            else
            {
                trees[i] = new IndexedPartialHashtree(((IndexedHash)hashes[i]).order, hash);
            }
        }
    return trees
    }

}