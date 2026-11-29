/*
 * Copyright (c) 2009 IITP RAS
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Based on
 *      NS-2 AODV model developed by the CMU/MONARCH group and optimized and
 *      tuned by Samir Das and Mahesh Marina, University of Cincinnati;
 *
 *      AODV-UU implementation by Erik Nordström of Uppsala University
 *      https://web.archive.org/web/20100527072022/http://core.it.uu.se/core/index.php/AODV-UU
 *
 * Authors: Elena Buchatskaia <borovkovaes@iitp.ru>
 *          Pavel Boyko <boyko@iitp.ru>
 */
#ifndef AODVPACKET_H
#define AODVPACKET_H

#include "ns3/enum.h"
#include "ns3/header.h"
#include "ns3/ipv4-address.h"
#include "ns3/nstime.h"

#include <iostream>
#include <map>

namespace ns3
{
namespace aodv
{

/**
 * @ingroup aodv
 * @brief MessageType enumeration
 */
enum MessageType
{
    AODVTYPE_RREQ = 1,    //!< AODVTYPE_RREQ
    AODVTYPE_RREP = 2,    //!< AODVTYPE_RREP
    AODVTYPE_RERR = 3,    //!< AODVTYPE_RERR
    AODVTYPE_RREP_ACK = 4 //!< AODVTYPE_RREP_ACK
};

/**
 * @ingroup aodv
 * @brief AODV types
 */
class TypeHeader : public Header
{
  public:
    /**
     * constructor
     * @param t the AODV RREQ type
     */
    TypeHeader(MessageType t = AODVTYPE_RREQ);

    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId();
    TypeId GetInstanceTypeId() const override;
    uint32_t GetSerializedSize() const override;
    void Serialize(Buffer::Iterator start) const override;
    uint32_t Deserialize(Buffer::Iterator start) override;
    void Print(std::ostream& os) const override;

    /**
     * @returns the type
     */
    MessageType Get() const
    {
        return m_type;
    }

    /**
     * Check that type if valid
     * @returns true if the type is valid
     */
    bool IsValid() const
    {
        return m_valid;
    }

    /**
     * @brief Comparison operator
     * @param o header to compare
     * @return true if the headers are equal
     */
    bool operator==(const TypeHeader& o) const;

  private:
    MessageType m_type; ///< type of the message
    bool m_valid;       ///< Indicates if the message is valid
};

/**
 * @brief Stream output operator
 * @param os output stream
 * @param h the TypeHeader
 * @return updated stream
 */
std::ostream& operator<<(std::ostream& os, const TypeHeader& h);

/**
* @ingroup aodv
* @brief   Route Request (RREQ) Message Format
  \verbatim
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |     Type      |J|R|G|D|U|   Reserved          |   Hop Count   |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                            RREQ ID                            |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                    Destination IP Address                     |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                  Destination Sequence Number                  |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                    Originator IP Address                      |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                  Originator Sequence Number                   |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  \endverbatim
*/
class RreqHeader : public Header
{
  public:
    /**
     * constructor
     *
     * @param flags the message flags (0)
     * @param reserved the reserved bits (0)
     * @param hopCount the hop count
     * @param requestID the request ID
     * @param dst the destination IP address
     * @param dstSeqNo the destination sequence number
     * @param origin the origin IP address
     * @param originSeqNo the origin sequence number
     */
    RreqHeader(uint8_t flags = 0,
               uint8_t reserved = 0,
               uint8_t hopCount = 0,
               uint32_t requestID = 0,
               Ipv4Address dst = Ipv4Address(),
               uint32_t dstSeqNo = 0,
               Ipv4Address origin = Ipv4Address(),
               uint32_t originSeqNo = 0);

    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId();
    TypeId GetInstanceTypeId() const override;
    uint32_t GetSerializedSize() const override;
    void Serialize(Buffer::Iterator start) const override;
    uint32_t Deserialize(Buffer::Iterator start) override;
    void Print(std::ostream& os) const override;

    // Fields
    /**
     * @brief Set the hop count
     * @param count the hop count
     */
    void SetHopCount(uint8_t count)
    {
        m_hopCount = count;
    }

    /**
     * @brief Get the hop count
     * @return the hop count
     */
    uint8_t GetHopCount() const
    {
        return m_hopCount;
    }

    /**
     * @brief Set the request ID
     * @param id the request ID
     */
    void SetId(uint32_t id)
    {
        m_requestID = id;
    }

    /**
     * @brief Get the request ID
     * @return the request ID
     */
    uint32_t GetId() const
    {
        return m_requestID;
    }

    /**
     * @brief Set the destination address
     * @param a the destination address
     */
    void SetDst(Ipv4Address a)
    {
        m_dst = a;
    }

    /**
     * @brief Get the destination address
     * @return the destination address
     */
    Ipv4Address GetDst() const
    {
        return m_dst;
    }

    /**
     * @brief Set the destination sequence number
     * @param s the destination sequence number
     */
    void SetDstSeqno(uint32_t s)
    {
        m_dstSeqNo = s;
    }

    /**
     * @brief Get the destination sequence number
     * @return the destination sequence number
     */
    uint32_t GetDstSeqno() const
    {
        return m_dstSeqNo;
    }

    /**
     * @brief Set the origin address
     * @param a the origin address
     */
    void SetOrigin(Ipv4Address a)
    {
        m_origin = a;
    }

    /**
     * @brief Get the origin address
     * @return the origin address
     */
    Ipv4Address GetOrigin() const
    {
        return m_origin;
    }

    /**
     * @brief Set the origin sequence number
     * @param s the origin sequence number
     */
    void SetOriginSeqno(uint32_t s)
    {
        m_originSeqNo = s;
    }

    /**
     * @brief Get the origin sequence number
     * @return the origin sequence number
     */
    uint32_t GetOriginSeqno() const
    {
        return m_originSeqNo;
    }

    // Flags
    /**
     * @brief Set the gratuitous RREP flag
     * @param f the gratuitous RREP flag
     */
    void SetGratuitousRrep(bool f);
    /**
     * @brief Get the gratuitous RREP flag
     * @return the gratuitous RREP flag
     */
    bool GetGratuitousRrep() const;
    /**
     * @brief Set the Destination only flag
     * @param f the Destination only flag
     */
    void SetDestinationOnly(bool f);
    /**
     * @brief Get the Destination only flag
     * @return the Destination only flag
     */
    bool GetDestinationOnly() const;
    /**
     * @brief Set the unknown sequence number flag
     * @param f the unknown sequence number flag
     */
    void SetUnknownSeqno(bool f);
    /**
     * @brief Get the unknown sequence number flag
     * @return the unknown sequence number flag
     */
    bool GetUnknownSeqno() const;

    /**
     * @brief Comparison operator
     * @param o RREQ header to compare
     * @return true if the RREQ headers are equal
     */
    bool operator==(const RreqHeader& o) const;

  private:
    uint8_t m_flags;        ///< |J|R|G|D|U| bit flags, see RFC
    uint8_t m_reserved;     ///< Not used (must be 0)
    uint8_t m_hopCount;     ///< Hop Count
    uint32_t m_requestID;   ///< RREQ ID
    Ipv4Address m_dst;      ///< Destination IP Address
    uint32_t m_dstSeqNo;    ///< Destination Sequence Number
    Ipv4Address m_origin;   ///< Originator IP Address
    uint32_t m_originSeqNo; ///< Source Sequence Number
};

/**
 * @brief Stream output operator
 * @param os output stream
 * @return updated stream
 */
std::ostream& operator<<(std::ostream& os, const RreqHeader&);

/**
* @ingroup aodv
* @brief Route Reply (RREP) Message Format
  \verbatim
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |     Type      |R|A|    Reserved     |Prefix Sz|   Hop Count   |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                     Destination IP address                    |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                  Destination Sequence Number                  |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                    Originator IP address                      |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                           Lifetime                            |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  \endverbatim
*/
class RrepHeader : public Header
{
  public:
    /**
     * constructor
     *
     * @param prefixSize the prefix size (0)
     * @param hopCount the hop count (0)
     * @param dst the destination IP address
     * @param dstSeqNo the destination sequence number
     * @param origin the origin IP address
     * @param lifetime the lifetime
     */
    RrepHeader(uint8_t prefixSize = 0,
               uint8_t hopCount = 0,
               Ipv4Address dst = Ipv4Address(),
               uint32_t dstSeqNo = 0,
               Ipv4Address origin = Ipv4Address(),
               Time lifetime = MilliSeconds(0));
    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId();
    TypeId GetInstanceTypeId() const override;
    uint32_t GetSerializedSize() const override;
    void Serialize(Buffer::Iterator start) const override;
    uint32_t Deserialize(Buffer::Iterator start) override;
    void Print(std::ostream& os) const override;

    // Fields
    /**
     * @brief Set the hop count
     * @param count the hop count
     */
    void SetHopCount(uint8_t count)
    {
        m_hopCount = count;
    }

    /**
     * @brief Get the hop count
     * @return the hop count
     */
    uint8_t GetHopCount() const
    {
        return m_hopCount;
    }

    /**
     * @brief Set the destination address
     * @param a the destination address
     */
    void SetDst(Ipv4Address a)
    {
        m_dst = a;
    }

    /**
     * @brief Get the destination address
     * @return the destination address
     */
    Ipv4Address GetDst() const
    {
        return m_dst;
    }

    /**
     * @brief Set the destination sequence number
     * @param s the destination sequence number
     */
    void SetDstSeqno(uint32_t s)
    {
        m_dstSeqNo = s;
    }

    /**
     * @brief Get the destination sequence number
     * @return the destination sequence number
     */
    uint32_t GetDstSeqno() const
    {
        return m_dstSeqNo;
    }

    /**
     * @brief Set the origin address
     * @param a the origin address
     */
    void SetOrigin(Ipv4Address a)
    {
        m_origin = a;
    }

    /**
     * @brief Get the origin address
     * @return the origin address
     */
    Ipv4Address GetOrigin() const
    {
        return m_origin;
    }

    /**
     * @brief Set the lifetime
     * @param t the lifetime
     */
    void SetLifeTime(Time t);
    /**
     * @brief Get the lifetime
     * @return the lifetime
     */
    Time GetLifeTime() const;

    // Flags
    /**
     * @brief Set the ack required flag
     * @param f the ack required flag
     */
    void SetAckRequired(bool f);
    bool GetAckRequired() const;

    /**
     * @brief Set the hello extension flag (CRISP Stage 3)
     * @param f the hello extension flag
     */
    void SetHelloExtension(bool f);
    /**
     * @brief get the hello extension flag
     * @return the hello extension flag
     */
    bool GetHelloExtension() const;

    /**
     * @brief Set whether this RREP carries the MDA-AODV Flooding-ID extension.
     * @param f enable flag
     */
    void SetMdaFloodingIdExtension(bool f);
    /**
     * @brief Get whether this RREP carries the MDA-AODV Flooding-ID extension.
     * @return true when the Flooding-ID field is present
     */
    bool GetMdaFloodingIdExtension() const;

    /**
     * @brief Set the prefix size
     * @param sz the prefix size
     */
    void SetPrefixSize(uint8_t sz);
    /**
     * @brief Set the prefix size
     * @return the prefix size
     */
    uint8_t GetPrefixSize() const;

    // Kinematic Extensions for Stage 3
    void SetKinematicX(float x) { m_kinematicX = x; }
    float GetKinematicX() const { return m_kinematicX; }
    void SetKinematicY(float y) { m_kinematicY = y; }
    float GetKinematicY() const { return m_kinematicY; }
    void SetKinematicZ(float z) { m_kinematicZ = z; }
    float GetKinematicZ() const { return m_kinematicZ; }
    
    void SetKinematicVx(float vx) { m_kinematicVx = vx; }
    float GetKinematicVx() const { return m_kinematicVx; }
    void SetKinematicVy(float vy) { m_kinematicVy = vy; }
    float GetKinematicVy() const { return m_kinematicVy; }
    void SetKinematicVz(float vz) { m_kinematicVz = vz; }
    float GetKinematicVz() const { return m_kinematicVz; }

    /**
     * @brief Set the CRISP Objective Freshness Authority authenticator.
     *
     * For the per-node hash-chain (SEAD-style) variant this is the revealed
     * chain value h_{N-seq} for the destination; a receiver hashes it forward
     * `seq` times and checks it reaches the destination's published anchor.
     * @param t the 64-bit authenticator
     */
    void SetAuthTag(uint64_t t) { m_authTag = t; }

    /**
     * @brief Get the CRISP Objective Freshness Authority authenticator.
     * @return the 64-bit authenticator
     */
    uint64_t GetAuthTag() const { return m_authTag; }

    /**
     * @brief Set the CRISP hash-chain epoch (incremented on rekey).
     * @param e the epoch number
     */
    void SetEpoch(uint16_t e) { m_epoch = e; }

    /**
     * @brief Get the CRISP hash-chain epoch.
     * @return the epoch number
     */
    uint16_t GetEpoch() const { return m_epoch; }

    /**
     * @brief Set the CRISP hash-chain anchor advertised in HELLO-extension RREPs.
     * @param a the current epoch anchor hN
     */
    void SetAnchor(uint64_t a) { m_anchor = a; }

    /**
     * @brief Get the CRISP hash-chain anchor advertised in HELLO-extension RREPs.
     * @return the current epoch anchor hN
     */
    uint64_t GetAnchor() const { return m_anchor; }

    /**
     * @brief Set the RREQ Flooding-ID that caused this RREP.
     * @param id RREQ identifier
     */
    void SetMdaFloodingId(uint32_t id) { m_mdaFloodingId = id; }

    /**
     * @brief Get the RREQ Flooding-ID carried by this RREP.
     * @return RREQ identifier, or zero when extension is absent
     */
    uint32_t GetMdaFloodingId() const { return m_mdaFloodingId; }

    /**
     * Configure RREP to be a Hello message
     *
     * @param src the source IP address
     * @param srcSeqNo the source sequence number
     * @param lifetime the lifetime of the message
     */
    void SetHello(Ipv4Address src, uint32_t srcSeqNo, Time lifetime);

    /**
     * @brief Comparison operator
     * @param o RREP header to compare
     * @return true if the RREP headers are equal
     */
    bool operator==(const RrepHeader& o) const;

  private:
    uint8_t m_flags;      ///< A - acknowledgment required flag
    uint8_t m_prefixSize; ///< Prefix Size
    uint8_t m_hopCount;   ///< Hop Count
    Ipv4Address m_dst;    ///< Destination IP Address
    uint32_t m_dstSeqNo;  ///< Destination Sequence Number
    Ipv4Address m_origin; ///< Source IP Address
    uint32_t m_lifeTime;  ///< Lifetime (in milliseconds)

    float m_kinematicX;  ///< X position (meters)
    float m_kinematicY;  ///< Y position (meters)
    float m_kinematicZ;  ///< Z position (meters)
    float m_kinematicVx; ///< X velocity (meters/second)
    float m_kinematicVy; ///< Y velocity (meters/second)
    float m_kinematicVz;  ///< Z velocity (meters/second)
    uint64_t m_authTag{0}; ///< CRISP Objective Freshness Authority tag (hash-chain revealed value)
    uint16_t m_epoch{0}; ///< CRISP hash-chain epoch. Separate 2-byte field (29B RREP), not bit-packed, so long runs avoid uint8 wrap while preserving full 64-bit tag entropy.
    uint64_t m_anchor{0}; ///< CRISP HELLO-only anchor advertisement for distributed local anchor caches.
    uint32_t m_mdaFloodingId{0}; ///< MDA-AODV RREQ Flooding-ID extension.
};

/**
 * @brief Stream output operator
 * @param os output stream
 * @return updated stream
 */
std::ostream& operator<<(std::ostream& os, const RrepHeader&);

/**
* @ingroup aodv
* @brief Route Reply Acknowledgment (RREP-ACK) Message Format
  \verbatim
  0                   1
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |     Type      |   Reserved    |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  \endverbatim
*/
class RrepAckHeader : public Header
{
  public:
    /// constructor
    RrepAckHeader();

    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId();
    TypeId GetInstanceTypeId() const override;
    uint32_t GetSerializedSize() const override;
    void Serialize(Buffer::Iterator start) const override;
    uint32_t Deserialize(Buffer::Iterator start) override;
    void Print(std::ostream& os) const override;

    /**
     * @brief Comparison operator
     * @param o RREP header to compare
     * @return true if the RREQ headers are equal
     */
    bool operator==(const RrepAckHeader& o) const;

  private:
    uint8_t m_reserved; ///< Not used (must be 0)
};

/**
 * @brief Stream output operator
 * @param os output stream
 * @return updated stream
 */
std::ostream& operator<<(std::ostream& os, const RrepAckHeader&);

/**
* @ingroup aodv
* @brief Route Error (RERR) Message Format
  \verbatim
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |     Type      |N|          Reserved           |   DestCount   |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |            Unreachable Destination IP Address (1)             |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |         Unreachable Destination Sequence Number (1)           |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-|
  |  Additional Unreachable Destination IP Addresses (if needed)  |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |Additional Unreachable Destination Sequence Numbers (if needed)|
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  \endverbatim
*/
class RerrHeader : public Header
{
  public:
    /// constructor
    RerrHeader();

    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId();
    TypeId GetInstanceTypeId() const override;
    uint32_t GetSerializedSize() const override;
    void Serialize(Buffer::Iterator i) const override;
    uint32_t Deserialize(Buffer::Iterator start) override;
    void Print(std::ostream& os) const override;

    // No delete flag
    /**
     * @brief Set the no delete flag
     * @param f the no delete flag
     */
    void SetNoDelete(bool f);
    /**
     * @brief Get the no delete flag
     * @return the no delete flag
     */
    bool GetNoDelete() const;

    /**
     * @brief Add unreachable node address and its sequence number in RERR header
     * @param dst unreachable IPv4 address
     * @param seqNo unreachable sequence number
     * @return false if we already added maximum possible number of unreachable destinations
     */
    bool AddUnDestination(Ipv4Address dst, uint32_t seqNo);
    /**
     * @brief Delete pair (address + sequence number) from REER header, if the number of unreachable
     * destinations > 0
     * @param un unreachable pair (address + sequence number)
     * @return true on success
     */
    bool RemoveUnDestination(std::pair<Ipv4Address, uint32_t>& un);
    /// Clear header
    void Clear();

    /**
     * @returns number of unreachable destinations in RERR message
     */
    uint8_t GetDestCount() const
    {
        return (uint8_t)m_unreachableDstSeqNo.size();
    }

    /**
     * @brief Comparison operator
     * @param o RERR header to compare
     * @return true if the RERR headers are equal
     */
    bool operator==(const RerrHeader& o) const;

  private:
    uint8_t m_flag;     ///< No delete flag
    uint8_t m_reserved; ///< Not used (must be 0)

    /// List of Unreachable destination: IP addresses and sequence numbers
    std::map<Ipv4Address, uint32_t> m_unreachableDstSeqNo;
};

/**
 * @brief Stream output operator
 * @param os output stream
 * @return updated stream
 */
std::ostream& operator<<(std::ostream& os, const RerrHeader&);

} // namespace aodv
} // namespace ns3

#endif /* AODVPACKET_H */
