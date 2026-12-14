// -*- coding: utf-8 -*-
#include "ZProtocol.h"

// ---------------------------------------------------------------- кодек
void ZProtocol::macAll(uint8_t* dst6) {
  memset(dst6, 0xFF, 6);
}

bool ZProtocol::valid(const uint8_t* p, uint16_t len) {
  return len >= ZP_LEN && p[ZP_POS_MARK] == ZP_MARK;
}

bool ZProtocol::toMe(const uint8_t* p, const uint8_t* mac) {
  return mac && memcmp(p + ZP_POS_DST, mac, 6) == 0;
}

bool ZProtocol::fromMe(const uint8_t* p, const uint8_t* mac) {
  return mac && memcmp(p + ZP_POS_SRC, mac, 6) == 0;
}

bool ZProtocol::toAll(const uint8_t* p) {
  static const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  return memcmp(p + ZP_POS_DST, ff, 6) == 0;
}

uint16_t ZProtocol::getID(const uint8_t* p) {
  // little-endian: младший байт впереди
  return (uint16_t)(((uint16_t)p[ZP_POS_IDL] << 8) | p[ZP_POS_IDH]);
}

float ZProtocol::getF32(const uint8_t* p) {
  uint32_t u = ((uint32_t)p[ZP_POS_VAL]) |
               ((uint32_t)p[ZP_POS_VAL + 1] << 8) |
               ((uint32_t)p[ZP_POS_VAL + 2] << 16) |
               ((uint32_t)p[ZP_POS_VAL + 3] << 24);
  float v;
  memcpy(&v, &u, 4);
  return v;
}

void ZProtocol::putF32(uint8_t* p, float v) {
  uint32_t u;
  memcpy(&u, &v, 4);
  p[ZP_POS_VAL]     = (uint8_t)(u & 0xFF);
  p[ZP_POS_VAL + 1] = (uint8_t)((u >> 8) & 0xFF);
  p[ZP_POS_VAL + 2] = (uint8_t)((u >> 16) & 0xFF);
  p[ZP_POS_VAL + 3] = (uint8_t)((u >> 24) & 0xFF);
}

void ZProtocol::make(uint8_t* p, uint8_t type, uint8_t dev, uint8_t ver, uint8_t seq,
                     uint16_t id, float value, uint8_t flags,
                     const uint8_t* dst, const uint8_t* src) {
  memset(p, 0, ZP_LEN);
  p[ZP_POS_MARK]  = ZP_MARK;
  p[ZP_POS_TYPE]  = type;
  p[ZP_POS_DEV]   = dev;
  p[ZP_POS_VER]   = ver;
  p[ZP_POS_SEQ]   = seq;
  p[ZP_POS_IDH]   = (uint8_t)(id & 0xFF);          // младший байт
  p[ZP_POS_IDL]   = (uint8_t)((id >> 8) & 0xFF);   // старший байт
  putF32(p, value);
  p[ZP_POS_FLAGS] = flags;
  memcpy(p + ZP_POS_DST, dst, 6);
  memcpy(p + ZP_POS_SRC, src, 6);
}

// ---------------------------------------------------------------- реестр
void ZProtocol::begin(const uint8_t* myMac, uint8_t devType, uint8_t fwVerX10) {
  _mac = myMac;
  _devType = devType;
  _ver = fwVerX10;
}

bool ZProtocol::addCall(uint16_t id, ZFn fn) {
  return addCall(id, id, fn);
}

bool ZProtocol::addCall(uint16_t first, uint16_t last, ZFn fn) {
  if (!fn || first > last) return false;
  for (uint8_t i = 0; i < _cnt; i++) {
    if (_calls[i].first == first && _calls[i].last == last) {   // замена
      _calls[i].fn = fn;
      return true;
    }
  }
  if (_cnt >= MAX_CALLS) return false;
  _calls[_cnt].first = first;
  _calls[_cnt].last = last;
  _calls[_cnt].fn = fn;
  _cnt++;
  return true;
}

bool ZProtocol::removeCall(uint16_t id) {
  for (uint8_t i = 0; i < _cnt; i++) {
    if (id >= _calls[i].first && id <= _calls[i].last) {
      for (uint8_t k = i; k + 1 < _cnt; k++) _calls[k] = _calls[k + 1];
      _cnt--;
      return true;
    }
  }
  return false;
}

ZProtocol::ZFn ZProtocol::findCall(uint16_t id) const {
  for (uint8_t i = 0; i < _cnt; i++) {
    if (id >= _calls[i].first && id <= _calls[i].last) return _calls[i].fn;
  }
  return nullptr;
}

// ---------------------------------------------------------------- ответы
void ZProtocol::replyTo(const uint8_t* req, uint8_t type, uint16_t id, float v, uint8_t flags) {
  uint8_t out[ZP_LEN];
  make(out, type, _devType, _ver, req[ZP_POS_SEQ], id, v, flags,
       req + ZP_POS_SRC, _mac);
  rememberReply(req, out);
  if (_send) _send(out, ZP_LEN);
}

void ZProtocol::rememberReply(const uint8_t* req, const uint8_t* reply) {
  memcpy(_lastSrc, req + ZP_POS_SRC, 6);
  _lastSeq = req[ZP_POS_SEQ];
  _lastType = req[ZP_POS_TYPE];
  _lastId = getID(req);
  _lastValid = true;
  memcpy(_lastReply, reply, ZP_LEN);
  _haveReply = true;
}

void ZProtocol::sendStarted() {
  if (!_send || !_mac) return;
  uint8_t out[ZP_LEN];
  uint8_t all[6];
  macAll(all);
  make(out, ZP_STARTED, _devType, _ver, 0, 0, 0, 0, all, _mac);
  _send(out, ZP_LEN);
}

// ---------------------------------------------------------------- разбор
bool ZProtocol::handle(const uint8_t* data, uint16_t len) {
  if (!valid(data, len) || !_mac) return false;
  if (fromMe(data, _mac)) return false;               // свой же broadcast

  const uint8_t type = data[ZP_POS_TYPE];
  const uint16_t id = getID(data);
  const bool mine = toMe(data, _mac);
  const bool all = toAll(data);

  // ping отвечаем и на broadcast, и на unicast
  if (type == ZP_PING_REQ) {
    if (!mine && !all) return false;
    replyTo(data, ZP_PING_ACK, id, 0, 0);
    return true;
  }

  // остальное - только адресно
  if (!mine) return false;

  // дедупликация: тот же seq, тот же тип и тот же id от того же отправителя
  if (_lastValid && data[ZP_POS_SEQ] == _lastSeq && data[ZP_POS_TYPE] == _lastType &&
      getID(data) == _lastId && memcmp(data + ZP_POS_SRC, _lastSrc, 6) == 0) {
    if (_haveReply && _send) _send(_lastReply, ZP_LEN);
    return true;
  }

  switch (type) {
    case ZP_GET_PAR: {
      if (!_pget) { replyTo(data, ZP_NAN_PAR, id, 0, 0); return true; }
      float v = 0;
      int8_t r = _pget(id, &v);
      if (r == ZE_OK) replyTo(data, ZP_VAL_PAR, id, v, 0);
      else            replyTo(data, ZP_NAN_PAR, id, (float)r, 0);
      return true;
    }
    case ZP_SET_PAR: {
      if (!_pset) { replyTo(data, ZP_NAN_PAR, id, 0, 0); return true; }
      float applied = 0;
      int8_t r = _pset(id, getF32(data), &applied);
      if (r == ZE_OK) replyTo(data, ZP_VAL_PAR, id, applied, 0);
      else            replyTo(data, ZP_NAN_PAR, id, (float)r, 0);
      return true;
    }
    case ZP_GET_VAR:
    case ZP_SET_VAR: {
      ZFn fn = findCall(id);
      if (!fn) { replyTo(data, ZP_VAL_VAR, id, (float)ZE_NO_ID, ZF_ERR); return true; }
      float v = (type == ZP_SET_VAR) ? getF32(data) : 0;
      int8_t r = fn(id, (uint8_t)((type == ZP_SET_VAR) ? ZOP_SET : ZOP_GET), &v);
      if (r == ZE_OK) replyTo(data, ZP_VAL_VAR, id, v, 0);
      else            replyTo(data, ZP_VAL_VAR, id, (float)r, ZF_ERR);
      return true;
    }
    default:
      return true;                                     // чужой тип - молча игнорируем
  }
}
