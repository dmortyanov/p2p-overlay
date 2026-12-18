/// @file message_service.cpp
/// @brief Implementation of application messaging service.

#include "app/message_service.hpp"
#include <sodium.h>
#include <algorithm>
#include <chrono>

namespace p2p::app {

namespace {

uint64_t current_unix_timestamp() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

Bytes build_e2e_aad(const NodeID& sender_id, const NodeID& recipient_id, const RequestID& msg_id) {
    Bytes aad;
    aad.reserve(NodeID::SIZE * 2 + RequestID::SIZE);
    aad.insert(aad.end(), sender_id.data.begin(), sender_id.data.end());
    aad.insert(aad.end(), recipient_id.data.begin(), recipient_id.data.end());
    aad.insert(aad.end(), msg_id.data.begin(), msg_id.data.end());
    return aad;
}

} // namespace

MessageService::MessageService(NodeID self_id,
                               std::size_t max_dedup_history,
                               const identity::Keypair* self_keypair)
    : self_id_(self_id),
      max_dedup_history_(std::max<std::size_t>(100, max_dedup_history)),
      self_keypair_(self_keypair) {}

std::optional<std::string> MessageService::encrypt_e2e_for_recipient(
    std::string_view plaintext,
    const NodeID& sender_id,
    const NodeID& recipient_id,
    const RequestID& msg_id,
    const std::array<uint8_t, identity::ED25519_PK_SIZE>& recipient_ed25519_pk) {
    auto recipient_xpk = identity::Keypair::ed25519_pk_to_x25519(recipient_ed25519_pk);
    if (!recipient_xpk) {
        return std::nullopt;
    }

    auto eph = security::X25519Keypair::generate();
    auto ss = security::x25519_diffie_hellman(eph.secret_key, *recipient_xpk);
    if (!ss) {
        return std::nullopt;
    }

    auto prk = security::hkdf_extract(nullptr, 0, ss->data(), ss->size());
    auto okm = security::hkdf_expand(prk, "p2p-e2e-msg-v1", security::AEAD_KEY_SIZE);
    std::array<uint8_t, security::AEAD_KEY_SIZE> key{};
    std::copy_n(okm.begin(), security::AEAD_KEY_SIZE, key.begin());

    auto nonce = security::construct_aead_nonce(1);
    auto aad = build_e2e_aad(sender_id, recipient_id, msg_id);
    auto ct = security::chacha20_poly1305_encrypt(
        reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size(),
        aad.data(), aad.size(),
        nonce, key);
    sodium_memzero(key.data(), key.size());
    sodium_memzero(prk.data(), prk.size());

    std::string packed;
    packed.reserve(security::X25519_KEY_SIZE + ct.size());
    packed.append(reinterpret_cast<const char*>(eph.public_key.data()), eph.public_key.size());
    packed.append(reinterpret_cast<const char*>(ct.data()), ct.size());
    return packed;
}

std::optional<std::string> MessageService::decrypt_e2e_with_keypair(
    const AppMessage& msg,
    const identity::Keypair& recipient_keypair) {
    if (msg.text.size() < security::X25519_KEY_SIZE + security::AEAD_TAG_SIZE) {
        return std::nullopt;
    }

    std::array<uint8_t, security::X25519_KEY_SIZE> eph_pk{};
    std::memcpy(eph_pk.data(), msg.text.data(), security::X25519_KEY_SIZE);

    auto self_xsk = recipient_keypair.x25519_secret_key();
    if (!self_xsk) {
        return std::nullopt;
    }

    auto ss = security::x25519_diffie_hellman(*self_xsk, eph_pk);
    sodium_memzero(self_xsk->data(), self_xsk->size());
    if (!ss) {
        return std::nullopt;
    }

    auto prk = security::hkdf_extract(nullptr, 0, ss->data(), ss->size());
    auto okm = security::hkdf_expand(prk, "p2p-e2e-msg-v1", security::AEAD_KEY_SIZE);
    std::array<uint8_t, security::AEAD_KEY_SIZE> key{};
    std::copy_n(okm.begin(), security::AEAD_KEY_SIZE, key.begin());

    auto nonce = security::construct_aead_nonce(1);
    auto aad = build_e2e_aad(msg.sender_id, msg.recipient_id, msg.msg_id);
    const uint8_t* ct_ptr = reinterpret_cast<const uint8_t*>(msg.text.data()) + security::X25519_KEY_SIZE;
    std::size_t ct_len = msg.text.size() - security::X25519_KEY_SIZE;
    auto pt = security::chacha20_poly1305_decrypt(ct_ptr, ct_len, aad.data(), aad.size(), nonce, key);
    sodium_memzero(key.data(), key.size());
    sodium_memzero(prk.data(), prk.size());

    if (!pt) {
        return std::nullopt;
    }
    return std::string(pt->begin(), pt->end());
}

RequestID MessageService::send_message(
    const NodeID& recipient,
    const std::string& text,
    const SendMsgFunc& send_func,
    DeliveryCallback delivery_cb,
    const std::optional<std::array<uint8_t, security::AEAD_KEY_SIZE>>& e2e_key,
    const std::optional<std::array<uint8_t, identity::ED25519_PK_SIZE>>& recipient_ed25519_pk) {

    AppMessage msg;
    msg.msg_id = RequestID::generate();
    msg.sender_id = self_id_;
    msg.recipient_id = recipient;
    msg.timestamp = current_unix_timestamp();

    if (e2e_key) {
        auto nonce = security::construct_aead_nonce(1);
        auto ct = security::chacha20_poly1305_encrypt(
            reinterpret_cast<const uint8_t*>(text.data()), text.size(),
            nullptr, 0,
            nonce, *e2e_key);
        msg.text = std::string(ct.begin(), ct.end());
        msg.is_e2e_encrypted = true;
    } else if (recipient_ed25519_pk) {
        auto packed = encrypt_e2e_for_recipient(text, self_id_, recipient, msg.msg_id, *recipient_ed25519_pk);
        if (!packed) {
            if (delivery_cb) {
                delivery_cb(false, "Failed to derive recipient X25519 E2E key");
            }
            return msg.msg_id;
        }
        msg.text = std::move(*packed);
        msg.is_e2e_encrypted = true;
    } else {
        msg.text = text;
        msg.is_e2e_encrypted = false;
    }

    {
        std::lock_guard lock(mutex_);
        PendingMessage pending;
        pending.message = msg;
        pending.callback = std::move(delivery_cb);
        pending.sent_at = std::chrono::steady_clock::now();
        pending_[msg.msg_id] = std::move(pending);
    }

    if (send_func) {
        send_func(recipient, msg);
    }

    return msg.msg_id;
}

AppAck MessageService::handle_app_message(
    const AppMessage& msg,
    const std::optional<std::array<uint8_t, security::AEAD_KEY_SIZE>>& e2e_key) {

    AppAck ack;
    ack.msg_id = msg.msg_id;
    ack.sender_id = self_id_;

    AppMessage dispatched = msg;

    {
        std::lock_guard lock(mutex_);
        if (seen_messages_.contains(msg.msg_id)) {
            // Already seen — deduplicate, return ACK without re-notifying listener
            ack.ok = true;
            return ack;
        }

        seen_messages_.insert(msg.msg_id);
        seen_order_.push_back(msg.msg_id);

        if (seen_order_.size() > max_dedup_history_) {
            auto oldest = seen_order_.front();
            seen_order_.pop_front();
            seen_messages_.erase(oldest);
        }
    }

    // Handle E2E decryption if needed
    if (msg.is_e2e_encrypted) {
        if (e2e_key) {
            auto nonce = security::construct_aead_nonce(1);
            auto pt = security::chacha20_poly1305_decrypt(
                reinterpret_cast<const uint8_t*>(msg.text.data()), msg.text.size(),
                nullptr, 0,
                nonce, *e2e_key);
            if (!pt) {
                ack.ok = false;
                ack.error_msg = "E2E decryption failed (corrupted or MAC mismatch)";
                return ack;
            }
            dispatched.text = std::string(pt->begin(), pt->end());
            dispatched.is_e2e_encrypted = false;
        } else if (self_keypair_) {
            auto pt_str = decrypt_e2e_with_keypair(msg, *self_keypair_);
            if (!pt_str) {
                ack.ok = false;
                ack.error_msg = "Asymmetric E2E decryption failed (MAC or key mismatch)";
                return ack;
            }
            dispatched.text = std::move(*pt_str);
            dispatched.is_e2e_encrypted = false;
        } else {
            ack.ok = false;
            ack.error_msg = "Missing E2E decryption key or identity keypair";
            return ack;
        }
    }

    if (on_message_cb_) {
        on_message_cb_(dispatched);
    }

    ack.ok = true;
    return ack;
}

bool MessageService::handle_app_ack(const AppAck& ack) {
    DeliveryCallback cb = nullptr;
    {
        std::lock_guard lock(mutex_);
        auto it = pending_.find(ack.msg_id);
        if (it == pending_.end()) return false;
        cb = std::move(it->second.callback);
        pending_.erase(it);
    }

    if (cb) {
        cb(ack.ok, ack.error_msg);
    }
    return true;
}

std::size_t MessageService::pending_messages_count() const {
    std::lock_guard lock(mutex_);
    return pending_.size();
}

bool MessageService::has_seen_message(const RequestID& mid) const {
    std::lock_guard lock(mutex_);
    return seen_messages_.contains(mid);
}

} // namespace p2p::app

