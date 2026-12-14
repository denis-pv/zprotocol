// -*- coding: utf-8 -*-
// ZProtocol — локальное управление устройством по UDP.
//
// Пакет фиксированной длины 24 байта:
//   0      маркер 0x7D
//   1      тип пакета
//   2      тип устройства (255 = любой)
//   3      версия прошивки * 10
//   4      seq (отбрасывание дублей)
//   5..6   id (uint16, little-endian)
//   7..10  value (float32 IEEE-754, little-endian)
//   11     flags
//   12..17 MAC получателя (FF x6 = всем)
//   18..23 MAC отправителя
//
// Реестр вызовов: id -> функция int8_t fn(uint16_t id, uint8_t op, float* v).
// Доступ (только чтение / только запись) определяется внутри обработчика.
#pragma once

#include <stdint.h>
#include <string.h>

#define ZP_MARK 0x7D
#define ZP_LEN  24

// ---- типы пакетов ----
enum : uint8_t {
  ZP_PING_REQ = 1,   // кто здесь? -> PING_ACK (отвечаем и на broadcast)
  ZP_PING_ACK = 2,
  ZP_STARTED  = 3,   // устройство запустилось, broadcast
  ZP_GET_PAR  = 4,   // запрос параметра меню (P-пространство) -> VAL_PAR | NAN_PAR
  ZP_VAL_PAR  = 5,
  ZP_NAN_PAR  = 6,
  ZP_SET_PAR  = 7,   // запись параметра меню -> VAL_PAR (эхо фактического) | NAN_PAR
  ZP_GET_VAR  = 12,  // вызов по id (V-пространство) -> VAL_VAR | VAL_VAR с флагом ошибки
  ZP_VAL_VAR  = 13,
  ZP_SET_VAR  = 14
};

// ---- операция для обработчика ----
enum : uint8_t { ZOP_GET = 0, ZOP_SET = 1 };

// ---- коды ответов обработчика ----
enum : int8_t {
  ZE_OK       = 0,    // успех
  ZE_NO_ID    = -1,   // такого id нет
  ZE_RO       = -2,   // только чтение
  ZE_WO       = -3,   // только запись
  ZE_RANGE    = -4,   // значение вне диапазона
  ZE_STATE    = -5,   // сейчас нельзя по состоянию
  ZE_BUSY     = -6,   // занято
  ZE_TYPE     = -7,   // неподдерживаемый тип
  ZE_ARGS     = -8,   // битые аргументы
  ZE_INTERNAL = -9,   // внутренняя ошибка
  ZE_NO_VALUE = -10   // значение недоступно
};

// ---- флаги пакета ----
#define ZF_ERR 0x02   // в ответе ошибка, value = код

// ---- тип устройства ----
#define ZT_ANY     255
#define ZT_TERAESP 10

// ---- позиции байтов ----
enum : uint8_t {
  ZP_POS_MARK  = 0,
  ZP_POS_TYPE  = 1,
  ZP_POS_DEV   = 2,
  ZP_POS_VER   = 3,
  ZP_POS_SEQ   = 4,
  ZP_POS_IDH   = 5,
  ZP_POS_IDL   = 6,
  ZP_POS_VAL   = 7,
  ZP_POS_FLAGS = 11,
  ZP_POS_DST   = 12,
  ZP_POS_SRC   = 18
};

class ZProtocol {
 public:
  typedef int8_t (*ZFn)(uint16_t id, uint8_t op, float* v);
  typedef bool   (*ZSendFn)(const uint8_t* pkt, uint16_t len);
  typedef int8_t (*ZParamGetFn)(uint16_t p, float* v);
  typedef int8_t (*ZParamSetFn)(uint16_t p, float in, float* applied);

  static const uint8_t MAX_CALLS = 24;

  // identity: свой MAC, тип устройства, версия прошивки * 10
  void begin(const uint8_t* myMac, uint8_t devType, uint8_t fwVerX10);

  // куда отдавать готовые пакеты (транспорт реализует скетч)
  void onSend(ZSendFn fn) { _send = fn; }

  // мост в P-пространство (параметры меню); может быть null
  void onParam(ZParamGetFn get, ZParamSetFn set) { _pget = get; _pset = set; }

  bool addCall(uint16_t id, ZFn fn);
  bool addCall(uint16_t first, uint16_t last, ZFn fn);
  bool removeCall(uint16_t id);
  uint8_t callCount() const { return _cnt; }

  // разобрать входящий пакет; true = это был пакет протокола (ответ уже отправлен)
  bool handle(const uint8_t* data, uint16_t len);

  // broadcast "я запустился"
  void sendStarted();

  // ---- кодек (статический, используется и клиентом) ----
  static void make(uint8_t* p, uint8_t type, uint8_t dev, uint8_t ver, uint8_t seq,
                   uint16_t id, float value, uint8_t flags,
                   const uint8_t* dst, const uint8_t* src);
  static bool toMe(const uint8_t* p, const uint8_t* mac);
  static bool fromMe(const uint8_t* p, const uint8_t* mac);
  static bool toAll(const uint8_t* p);
  static uint16_t getID(const uint8_t* p);
  static float getF32(const uint8_t* p);
  static void putF32(uint8_t* p, float v);
  static bool valid(const uint8_t* p, uint16_t len);
  static void macAll(uint8_t* dst6);

 private:
  struct Entry {
    uint16_t first;
    uint16_t last;
    ZFn fn;
  };

  Entry _calls[MAX_CALLS];
  uint8_t _cnt = 0;

  const uint8_t* _mac = nullptr;
  uint8_t _devType = 0;
  uint8_t _ver = 0;

  ZSendFn _send = nullptr;
  ZParamGetFn _pget = nullptr;
  ZParamSetFn _pset = nullptr;

  // дедупликация: повтор с тем же src+seq не выполняется, но ответ повторяется
  uint8_t _lastSrc[6] = {0, 0, 0, 0, 0, 0};
  uint8_t _lastSeq = 0;
  uint8_t _lastType = 0;
  uint16_t _lastId = 0;
  bool _lastValid = false;
  uint8_t _lastReply[ZP_LEN];
  bool _haveReply = false;

  ZFn findCall(uint16_t id) const;
  void replyTo(const uint8_t* req, uint8_t type, uint16_t id, float v, uint8_t flags);
  void rememberReply(const uint8_t* req, const uint8_t* reply);
};
