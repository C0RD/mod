#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace data_sync::firehose
{

class Sha256
{
public:
  Sha256()
  {
    Reset();
  }

  void Reset()
  {
    state_      = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    bit_len_    = 0;
    buffer_len_ = 0;
  }

  void Update(const void* data, size_t size)
  {
    const auto* bytes = static_cast<const uint8_t*>(data);
    bit_len_ += static_cast<uint64_t>(size) * 8;
    while (size > 0) {
      const size_t space = 64 - buffer_len_;
      const size_t take  = size < space ? size : space;
      for (size_t i = 0; i < take; ++i)
        buffer_[buffer_len_ + i] = bytes[i];
      buffer_len_ += take;
      bytes += take;
      size -= take;
      if (buffer_len_ == 64) {
        Transform(buffer_.data());
        buffer_len_ = 0;
      }
    }
  }

  std::array<uint8_t, 32> Finish()
  {
    std::array<uint8_t, 32> digest{};
    uint8_t                 pad[64] = {0x80};
    uint8_t                 len[8]  = {};
    for (int i = 0; i < 8; ++i)
      len[7 - i] = static_cast<uint8_t>((bit_len_ >> (i * 8)) & 0xff);

    const size_t rem     = buffer_len_;
    const size_t pad_len = (rem < 56) ? (56 - rem) : (120 - rem);
    Update(pad, pad_len);
    Update(len, 8);

    for (size_t i = 0; i < 8; ++i) {
      digest[i * 4]     = static_cast<uint8_t>((state_[i] >> 24) & 0xff);
      digest[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xff);
      digest[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xff);
      digest[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xff);
    }
    return digest;
  }

  static std::string Hex(const std::array<uint8_t, 32>& digest)
  {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string           out;
    out.resize(64);
    for (size_t i = 0; i < digest.size(); ++i) {
      out[i * 2]     = kHex[(digest[i] >> 4) & 0x0f];
      out[i * 2 + 1] = kHex[digest[i] & 0x0f];
    }
    return out;
  }

  static std::string HashHex(std::string_view data)
  {
    Sha256 sha;
    sha.Update(data.data(), data.size());
    return Hex(sha.Finish());
  }

private:
  static constexpr std::array<uint32_t, 64> k_ = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
      0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
      0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
      0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
      0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
      0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
      0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
  };

  static uint32_t Rotr(uint32_t x, uint32_t n)
  {
    return (x >> n) | (x << (32 - n));
  }

  void Transform(const uint8_t* block)
  {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) | (static_cast<uint32_t>(block[i * 4 + 1]) << 16)
             | (static_cast<uint32_t>(block[i * 4 + 2]) << 8) | static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i]              = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];

    for (int i = 0; i < 64; ++i) {
      const uint32_t s1    = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
      const uint32_t ch    = (e & f) ^ (~e & g);
      const uint32_t temp1 = h + s1 + ch + k_[i] + w[i];
      const uint32_t s0    = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
      const uint32_t maj   = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  std::array<uint32_t, 8> state_{};
  uint64_t                bit_len_    = 0;
  std::array<uint8_t, 64> buffer_{};
  size_t                  buffer_len_ = 0;
};

} // namespace data_sync::firehose
