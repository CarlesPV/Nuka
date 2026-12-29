import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nuka_client/core/api/api_v1_models.dart';
import 'package:nuka_client/core/api/nuka_api_client.dart';
import 'package:nuka_client/core/security/session_config.dart';
import 'package:nuka_client/core/security/spki_pinning.dart';

Map<String, dynamic> _loadOpenApiSpec() {
  final parentPath = File('../contracts/openapi.v1.json');
  final localPath = File('contracts/openapi.v1.json');
  final file = parentPath.existsSync() ? parentPath : localPath;
  if (!file.existsSync()) {
    throw StateError('Missing frozen OpenAPI spec at ${parentPath.path}');
  }
  return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
}

void _expectSchemaParity({
  required String schemaName,
  required Map<String, dynamic> schemas,
  required Map<String, dynamic> sampleJson,
  required dynamic Function(Map<String, dynamic>) fromJson,
  required Map<String, dynamic> Function(dynamic) toJson,
}) {
  final schema = schemas[schemaName] as Map<String, dynamic>?;
  expect(schema, isNotNull, reason: 'Missing schema $schemaName in openapi.v1.json');

  final properties = (schema!['properties'] as Map<String, dynamic>).keys.toSet();
  final requiredFields = (schema['required'] as List<dynamic>? ?? const <dynamic>[])
      .cast<String>()
      .toSet();

  final dto = fromJson(sampleJson);
  final roundTripped = toJson(dto);
  expect(
    roundTripped.keys.toSet(),
    equals(properties),
    reason: '$schemaName toJson keys must match OpenAPI properties',
  );
  expect(roundTripped, equals(sampleJson), reason: '$schemaName round-trip mismatch');

  if (sampleJson.containsKey('v')) {
    expect(roundTripped['v'], equals(1));
    final badVersion = Map<String, dynamic>.from(sampleJson)..['v'] = 2;
    expect(
      () => fromJson(badVersion),
      throwsFormatException,
      reason: '$schemaName must reject v != 1',
    );
  }

  for (final reqKey in requiredFields) {
    final missing = Map<String, dynamic>.from(sampleJson)..remove(reqKey);
    expect(
      () => fromJson(missing),
      throwsFormatException,
      reason: '$schemaName must reject missing required field "$reqKey"',
    );
  }

  final withExtra = Map<String, dynamic>.from(sampleJson)..['unexpected_extra'] = 'x';
  expect(
    () => fromJson(withExtra),
    throwsFormatException,
    reason: '$schemaName must reject unknown fields',
  );
}

void main() {
  late Map<String, dynamic> schemas;

  setUpAll(() {
    final spec = _loadOpenApiSpec();
    schemas = (spec['components'] as Map<String, dynamic>)['schemas'] as Map<String, dynamic>;
  });

  test('all 16 F1A Step 2B DTOs maintain exact OpenAPI 3.1 schema parity', () {
    final sampleLang = <String, dynamic>{
      'code': 'es',
      'stt_sla': 'tier1',
      'tts_native': true,
      'pii_ner_verified': true,
    };
    _expectSchemaParity(
      schemaName: 'SupportedLanguageDto',
      schemas: schemas,
      sampleJson: sampleLang,
      fromJson: SupportedLanguageDto.fromJson,
      toJson: (d) => (d as SupportedLanguageDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'CapabilitiesResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'sku': 'sku-personal',
        'active_packs': <String>['core'],
        'supported_languages': <Map<String, dynamic>>[sampleLang],
      },
      fromJson: CapabilitiesResponseDto.fromJson,
      toJson: (d) => (d as CapabilitiesResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'ConversationCreateRequest',
      schemas: schemas,
      sampleJson: <String, dynamic>{'v': 1, 'title': 'Mi chat'},
      fromJson: ConversationCreateRequestDto.fromJson,
      toJson: (d) => (d as ConversationCreateRequestDto).toJson(),
    );

    final sampleConv = <String, dynamic>{
      'conversation_id': 'conv_1',
      'is_tainted': false,
      'created_at': '2026-12-29T10:00:00Z',
    };
    _expectSchemaParity(
      schemaName: 'ConversationSummaryDto',
      schemas: schemas,
      sampleJson: sampleConv,
      fromJson: ConversationSummaryDto.fromJson,
      toJson: (d) => (d as ConversationSummaryDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'ConversationListResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'conversations': <Map<String, dynamic>>[sampleConv],
        'next_cursor': null,
      },
      fromJson: ConversationListResponseDto.fromJson,
      toJson: (d) => (d as ConversationListResponseDto).toJson(),
    );

    final sampleMsg = <String, dynamic>{
      'message_id': 'msg_1',
      'role': 'assistant',
      'content': 'Hola',
      'is_tainted': false,
      'created_at': '2026-12-29T10:00:01Z',
    };
    _expectSchemaParity(
      schemaName: 'MessageDto',
      schemas: schemas,
      sampleJson: sampleMsg,
      fromJson: MessageDto.fromJson,
      toJson: (d) => (d as MessageDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'MessageListResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'messages': <Map<String, dynamic>>[sampleMsg],
        'next_cursor': null,
      },
      fromJson: MessageListResponseDto.fromJson,
      toJson: (d) => (d as MessageListResponseDto).toJson(),
    );

    final sampleMem = <String, dynamic>{
      'memory_id': 'mem_1',
      'content': 'Prefiere respuestas breves',
      'confirmed': true,
      'updated_at': '2026-12-29T10:00:02Z',
    };
    _expectSchemaParity(
      schemaName: 'MemorySummaryDto',
      schemas: schemas,
      sampleJson: sampleMem,
      fromJson: MemorySummaryDto.fromJson,
      toJson: (d) => (d as MemorySummaryDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'MemoryListResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'memories': <Map<String, dynamic>>[sampleMem],
        'next_cursor': null,
      },
      fromJson: MemoryListResponseDto.fromJson,
      toJson: (d) => (d as MemoryListResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'MemoryUpdateRequest',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'memory_id': 'mem_1',
        'content': 'Prefiere respuestas claras',
      },
      fromJson: MemoryUpdateRequestDto.fromJson,
      toJson: (d) => (d as MemoryUpdateRequestDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'RuleListResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'rules_json': <String>['{"rule_id":"r1","max_autonomy_level":"L1"}'],
        'next_cursor': null,
      },
      fromJson: RuleListResponseDto.fromJson,
      toJson: (d) => (d as RuleListResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'RulePutRequest',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'rule_id': 'r1',
        'max_autonomy_level': 'L1',
        'quiet_hours_json': '{"start":"22:00","end":"07:00"}',
      },
      fromJson: RulePutRequestDto.fromJson,
      toJson: (d) => (d as RulePutRequestDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'AiAbuseReportRequest',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'category': 'harmful_content',
        'note_0pii': 'Respuesta inadecuada',
        'trace_id_ref': 'tr_01',
      },
      fromJson: AiAbuseReportRequestDto.fromJson,
      toJson: (d) => (d as AiAbuseReportRequestDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'AiAbuseReportResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'report_id': 'rep_1',
        'status': 'accepted',
      },
      fromJson: AiAbuseReportResponseDto.fromJson,
      toJson: (d) => (d as AiAbuseReportResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'WsTicketResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'ticket': 'tkt_abc123',
        'ttl_secs': 30,
      },
      fromJson: WsTicketResponseDto.fromJson,
      toJson: (d) => (d as WsTicketResponseDto).toJson(),
    );

    _expectSchemaParity(
      schemaName: 'GenericOkResponse',
      schemas: schemas,
      sampleJson: <String, dynamic>{
        'v': 1,
        'status': 'ok',
      },
      fromJson: GenericOkResponseDto.fromJson,
      toJson: (d) => (d as GenericOkResponseDto).toJson(),
    );
  });

  group('HttpNukaApiClient loopback REST & WebSocket', () {
    late HttpServer server;
    late List<Map<String, dynamic>> recordedRequests;
    late List<WebSocket> upgradedSockets;
    String? lastWsQuery;
    String? lastWsSubprotocol;
    Map<String, dynamic>? firstWsClientFrame;
    bool simulateNonMonotonicSeq = false;
    bool simulateOversizedFrame = false;

    setUp(() async {
      recordedRequests = <Map<String, dynamic>>[];
      upgradedSockets = <WebSocket>[];
      lastWsQuery = null;
      lastWsSubprotocol = null;
      firstWsClientFrame = null;
      simulateNonMonotonicSeq = false;
      simulateOversizedFrame = false;

      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      unawaited(_serveMock(
        server,
        recordedRequests: recordedRequests,
        upgradedSockets: upgradedSockets,
        onWsUpgrade: (req, socket) {
          lastWsQuery = req.uri.query;
          lastWsSubprotocol = req.headers.value('sec-websocket-protocol');

          socket.listen((raw) {
            final frame = jsonDecode(raw as String) as Map<String, dynamic>;
            if (firstWsClientFrame == null) {
              firstWsClientFrame = frame;
              return;
            }
            final type = frame['type'] as String?;
            if (type == 'chat.send') {
              final convId = frame['conversation_id'] as String;
              if (simulateOversizedFrame) {
                socket.add(
                  jsonEncode(<String, dynamic>{
                    'v': 1,
                    'type': 'chat.delta',
                    'conversation_id': convId,
                    'delta': 'x' * (70 * 1024),
                    'seq': 1,
                  }),
                );
                return;
              }
              if (simulateNonMonotonicSeq) {
                socket.add(
                  jsonEncode(<String, dynamic>{
                    'v': 1,
                    'type': 'chat.delta',
                    'conversation_id': convId,
                    'delta': 'a',
                    'seq': 5,
                  }),
                );
                socket.add(
                  jsonEncode(<String, dynamic>{
                    'v': 1,
                    'type': 'chat.delta',
                    'conversation_id': convId,
                    'delta': 'b',
                    'seq': 4,
                  }),
                );
                return;
              }
              socket.add(jsonEncode(<String, dynamic>{
                'v': 1,
                'type': 'ASSISTANT_STATE_CHANGED',
                'event': 'ASSISTANT_STATE_CHANGED',
                'state': 'thinking',
                'conversation_id': convId,
                'seq': 1,
              }));
              socket.add(jsonEncode(<String, dynamic>{
                'v': 1,
                'type': 'chat.delta',
                'conversation_id': convId,
                'delta': 'Hola ',
                'seq': 2,
              }));
              socket.add(jsonEncode(<String, dynamic>{
                'v': 1,
                'type': 'ASSISTANT_STATE_CHANGED',
                'event': 'ASSISTANT_STATE_CHANGED',
                'state': 'idle',
                'conversation_id': convId,
                'seq': 3,
              }));
              socket.add(jsonEncode(<String, dynamic>{
                'v': 1,
                'type': 'chat.done',
                'conversation_id': convId,
                'route': 'local',
                'level': 'L0',
                'language': 'es',
                'is_tainted': false,
                'seq': 4,
              }));
            } else if (type == 'chat.cancel') {
              final convId = frame['conversation_id'] as String;
              socket.add(jsonEncode(<String, dynamic>{
                'v': 1,
                'type': 'chat.cancelled',
                'conversation_id': convId,
                'seq': 10,
              }));
            }
          });
        },
      ));
    });

    tearDown(() async {
      for (final socket in upgradedSockets) {
        await socket.close();
      }
      await server.close(force: true);
    });

    test('executes all REST endpoints with Bearer auth and Idempotency-Key', () async {
      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
          bearerToken: 'test-token-123',
        ),
      );
      addTearDown(client.dispose);

      final caps = await client.getCapabilities();
      expect(caps.sku, equals('sku-personal'));

      final created = await client.createConversation(title: 'Prueba');
      expect(created.conversationId, equals('conv_1'));

      final convs = await client.listConversations();
      expect(convs.conversations, hasLength(1));

      final msgs = await client.listMessages('conv_1');
      expect(msgs.messages, hasLength(1));

      final forked = await client.forkCleanConversation('conv_1');
      expect(forked.isTainted, isFalse);

      final cancelled = await client.cancelConversation('conv_1');
      expect(cancelled.status, equals('ok'));

      final mems = await client.listMemories();
      expect(mems.memories, hasLength(1));

      final memUpdated = await client.updateMemory('mem_1', 'Nuevo texto');
      expect(memUpdated.memoryId, equals('mem_1'));
      expect(memUpdated.content, equals('Nuevo texto'));
      expect(memUpdated.confirmed, isTrue);

      final memDeleted = await client.deleteMemory('mem_1');
      expect(memDeleted.status, equals('ok'));

      final rules = await client.listRules();
      expect(rules.rulesJson, hasLength(1));

      final rulePut = await client.putRule(
        ruleId: 'r1',
        maxAutonomyLevel: 'L1',
      );
      expect(rulePut.status, equals('ok'));

      final ruleDel = await client.deleteRule('r1');
      expect(ruleDel.status, equals('ok'));

      final report = await client.submitAiAbuseReport(
        category: 'harmful_content',
        note0Pii: 'Detalle sin PII',
      );
      expect(report.reportId, equals('rep_1'));

      // Every request must send Bearer token.
      for (final req in recordedRequests) {
        expect(req['auth'], equals('Bearer test-token-123'));
      }
      // Mutating POST/PATCH/PUT/DELETE requests carry an Idempotency-Key header.
      final mutating = recordedRequests.where(
        (r) => const <String>{'POST', 'PATCH', 'PUT', 'DELETE'}.contains(r['method']),
      );
      expect(mutating, isNotEmpty);
      for (final req in mutating) {
        expect(
          (req['idempotencyKey'] as String?)?.isNotEmpty,
          isTrue,
          reason: '${req['method']} ${req['path']} must include Idempotency-Key',
        );
      }
    });

    test('WebSocket authenticates via first-frame ticket with zero query or subprotocol leak', () async {
      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
          bearerToken: 'ws-token-abc',
        ),
      );
      addTearDown(client.dispose);

      final session = await client.openChatWebSocket();
      addTearDown(session.close);

      final events = <Map<String, dynamic>>[];
      final done = Completer<void>();
      final cancelled = Completer<void>();

      final sub = session.events.listen((event) {
        events.add(event);
        if (event['type'] == 'chat.done' && !done.isCompleted) {
          done.complete();
        }
        if (event['type'] == 'chat.cancelled' && !cancelled.isCompleted) {
          cancelled.complete();
        }
      });
      addTearDown(sub.cancel);

      await session.sendChat(conversationId: 'conv_1', text: 'Hola');
      await done.future.timeout(const Duration(seconds: 5));

      expect(lastWsQuery, isEmpty);
      expect(lastWsSubprotocol, isNull);
      expect(firstWsClientFrame, equals(<String, dynamic>{
        'v': 1,
        'type': 'auth',
        'ticket': 'tkt_loopback_1',
      }));

      expect(
        events.map((e) => e['type']).toList(),
        equals(<String>[
          'ASSISTANT_STATE_CHANGED',
          'chat.delta',
          'ASSISTANT_STATE_CHANGED',
          'chat.done',
        ]),
      );

      await session.sendCancel(conversationId: 'conv_1');
      await cancelled.future.timeout(const Duration(seconds: 5));
    });

    test('rejects non-loopback cleartext http and unpinned https fail-closed', () {
      expect(
        () => HttpNukaApiClient(
          NukaSessionConfig(
            baseUri: Uri.parse('http://example.com:8080'),
            bearerToken: 'tok',
          ),
        ),
        throwsA(anyOf(isA<FormatException>(), isA<StateError>(), isA<ArgumentError>())),
      );

      expect(
        () => HttpNukaApiClient(
          NukaSessionConfig(
            baseUri: Uri.parse('https://nuka.example.com:8443'),
            bearerToken: 'tok',
          ),
        ),
        throwsA(anyOf(isA<FormatException>(), isA<StateError>(), isA<ArgumentError>())),
      );

      // Valid https with valid SpkiPinConfig is allowed to construct.
      final validHttps = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('https://nuka.example.com:8443'),
          bearerToken: 'tok',
          spkiPinConfig: SpkiPinConfig(primarySha256Hex: 'a' * 64),
        ),
      );
      validHttps.dispose();
    });

    test('rejects non-monotonic seq and oversized > 64 KiB WebSocket frames', () async {
      simulateNonMonotonicSeq = true;
      final client1 = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
          bearerToken: 'tok',
        ),
      );
      addTearDown(client1.dispose);
      final s1 = await client1.openChatWebSocket();
      addTearDown(s1.close);

      final err1 = Completer<Object>();
      s1.events.listen((_) {}, onError: (Object e) {
        if (!err1.isCompleted) err1.complete(e);
      });
      await s1.sendChat(conversationId: 'conv_1', text: 'seq test');
      expect(await err1.future.timeout(const Duration(seconds: 5)), isNotNull);

      simulateNonMonotonicSeq = false;
      simulateOversizedFrame = true;
      firstWsClientFrame = null;

      final s2 = await client1.openChatWebSocket();
      addTearDown(s2.close);
      final err2 = Completer<Object>();
      s2.events.listen((_) {}, onError: (Object e) {
        if (!err2.isCompleted) err2.complete(e);
      });
      await s2.sendChat(conversationId: 'conv_1', text: 'size test');
      expect(await err2.future.timeout(const Duration(seconds: 5)), isNotNull);
    });
  });

  group('Gate 3 security regression tests (SEC-2B-01..09)', () {
    test('SEC-2B-01: rejects HTTP response > 1 MiB and non-identity Content-Encoding gzip', () async {
      final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => srv.close(force: true));

      var mode = 'oversized';
      unawaited(() async {
        await for (final req in srv) {
          await utf8.decoder.bind(req).join();
          if (mode == 'oversized') {
            req.response.headers.contentType = ContentType.json;
            req.response.write('{"v":1,"pad":"${'a' * (1024 * 1024 + 64)}"}');
          } else {
            req.response.headers.set(HttpHeaders.contentEncodingHeader, 'gzip');
            req.response.headers.contentType = ContentType.json;
            req.response.add(gzip.encode(utf8.encode('{"v":1,"status":"ok"}')));
          }
          await req.response.close();
        }
      }());

      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${srv.port}'),
          bearerToken: 'sec-token',
        ),
      );
      addTearDown(client.dispose);

      await expectLater(
        client.getCapabilities(),
        throwsA(isA<NukaApiException>()),
      );

      mode = 'gzip';
      await expectLater(
        client.getCapabilities(),
        throwsA(isA<NukaApiException>()),
      );
    });

    test('SEC-2B-02: rejects 302 redirect responses fail-closed without following', () async {
      final targetSrv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => targetSrv.close(force: true));
      var targetHit = false;
      unawaited(() async {
        await for (final req in targetSrv) {
          targetHit = true;
          await utf8.decoder.bind(req).join();
          req.response.headers.contentType = ContentType.json;
          req.response.write('{"v":1,"status":"ok"}');
          await req.response.close();
        }
      }());

      final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => srv.close(force: true));
      unawaited(() async {
        await for (final req in srv) {
          await utf8.decoder.bind(req).join();
          req.response.statusCode = HttpStatus.found;
          req.response.headers.set(
            HttpHeaders.locationHeader,
            'http://127.0.0.1:${targetSrv.port}/leak',
          );
          await req.response.close();
        }
      }());

      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${srv.port}'),
          bearerToken: 'sec-token',
        ),
      );
      addTearDown(client.dispose);

      await expectLater(
        client.getCapabilities(),
        throwsA(isA<NukaApiException>()),
      );
      expect(targetHit, isFalse);
    });

    test('SEC-2B-05: rejects invalid conversationId path segments', () async {
      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:8080'),
          bearerToken: 'sec-token',
        ),
      );
      addTearDown(client.dispose);

      for (final badId in const <String>['..', '.', '', 'a/b']) {
        await expectLater(
          () => client.listMessages(badId),
          throwsA(anyOf(isA<ArgumentError>(), isA<FormatException>())),
          reason: 'Expected listMessages("$badId") to fail closed',
        );
        await expectLater(
          () => client.forkCleanConversation(badId),
          throwsA(anyOf(isA<ArgumentError>(), isA<FormatException>())),
          reason: 'Expected forkCleanConversation("$badId") to fail closed',
        );
        await expectLater(
          () => client.cancelConversation(badId),
          throwsA(anyOf(isA<ArgumentError>(), isA<FormatException>())),
          reason: 'Expected cancelConversation("$badId") to fail closed',
        );
      }
    });

    test('SEC-2B-06: does not reflect non-ProblemDetails 500 HTML body in NukaApiException', () async {
      final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => srv.close(force: true));
      unawaited(() async {
        await for (final req in srv) {
          await utf8.decoder.bind(req).join();
          req.response.statusCode = HttpStatus.internalServerError;
          req.response.headers.contentType = ContentType.html;
          req.response.write('<html>secret stacktrace</html>');
          await req.response.close();
        }
      }());

      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${srv.port}'),
          bearerToken: 'sec-token',
        ),
      );
      addTearDown(client.dispose);

      Object? caught;
      try {
        await client.getCapabilities();
      } on NukaApiException catch (err) {
        caught = err;
      }
      expect(caught, isA<NukaApiException>());
      final message = (caught as NukaApiException).message;
      expect(message, isNot(contains('secret stacktrace')));
      expect(message, isNot(contains('<html>')));
    });

    test('SEC-2B-09: rejects unknown AI abuse report category and WS seq == 0', () async {
      expect(
        () => AiAbuseReportRequestDto.fromJson(<String, dynamic>{
          'v': 1,
          'category': 'invalid_cat',
        }),
        throwsFormatException,
      );

      final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final sockets = <WebSocket>[];
      addTearDown(() async {
        for (final s in sockets) {
          await s.close();
        }
        await srv.close(force: true);
      });

      unawaited(() async {
        await for (final req in srv) {
          if (req.uri.path == '/api/v1/ws') {
            final ws = await WebSocketTransformer.upgrade(req);
            sockets.add(ws);
            var authed = false;
            ws.listen((raw) {
              if (!authed) {
                authed = true;
                return;
              }
              ws.add(jsonEncode(<String, dynamic>{
                'v': 1,
                'type': 'chat.delta',
                'conversation_id': 'conv_1',
                'delta': 'bad seq',
                'seq': 0,
              }));
            });
            continue;
          }
          await utf8.decoder.bind(req).join();
          req.response.headers.contentType = ContentType.json;
          req.response.write(jsonEncode(<String, dynamic>{
            'v': 1,
            'ticket': 'tkt_seq0',
            'ttl_secs': 30,
          }));
          await req.response.close();
        }
      }());

      final client = HttpNukaApiClient(
        NukaSessionConfig(
          baseUri: Uri.parse('http://127.0.0.1:${srv.port}'),
          bearerToken: 'sec-token',
        ),
      );
      addTearDown(client.dispose);

      final session = await client.openChatWebSocket();
      addTearDown(session.close);
      final errCompleter = Completer<Object>();
      session.events.listen(
        (_) {},
        onError: (Object e) {
          if (!errCompleter.isCompleted) errCompleter.complete(e);
        },
      );

      await session.sendChat(conversationId: 'conv_1', text: 'seq 0 test');
      expect(await errCompleter.future.timeout(const Duration(seconds: 5)), isNotNull);
    });
  });
}

Future<void> _serveMock(
  HttpServer server, {
  required List<Map<String, dynamic>> recordedRequests,
  required List<WebSocket> upgradedSockets,
  required void Function(HttpRequest req, WebSocket socket) onWsUpgrade,
}) async {
  await for (final req in server) {
    final path = req.uri.path;
    if (path == '/api/v1/ws') {
      final socket = await WebSocketTransformer.upgrade(req);
      upgradedSockets.add(socket);
      onWsUpgrade(req, socket);
      continue;
    }

    // Drain request body before responding.
    await utf8.decoder.bind(req).join();
    recordedRequests.add(<String, dynamic>{
      'method': req.method,
      'path': path,
      'auth': req.headers.value(HttpHeaders.authorizationHeader),
      'idempotencyKey': req.headers.value('idempotency-key'),
    });

    req.response.headers.contentType = ContentType.json;
    Map<String, dynamic> body;
    if (req.method == 'GET' && path == '/api/v1/capabilities') {
      body = <String, dynamic>{
        'v': 1,
        'sku': 'sku-personal',
        'active_packs': <String>['core'],
        'supported_languages': <Map<String, dynamic>>[
          <String, dynamic>{
            'code': 'es',
            'stt_sla': 'tier1',
            'tts_native': true,
            'pii_ner_verified': true,
          },
        ],
      };
    } else if (req.method == 'POST' && path == '/api/v1/conversations') {
      body = <String, dynamic>{
        'conversation_id': 'conv_1',
        'is_tainted': false,
        'created_at': '2026-12-29T10:00:00Z',
      };
    } else if (req.method == 'GET' && path == '/api/v1/conversations') {
      body = <String, dynamic>{
        'v': 1,
        'conversations': <Map<String, dynamic>>[
          <String, dynamic>{
            'conversation_id': 'conv_1',
            'is_tainted': false,
            'created_at': '2026-12-29T10:00:00Z',
          },
        ],
        'next_cursor': null,
      };
    } else if (req.method == 'GET' && path == '/api/v1/conversations/conv_1/messages') {
      body = <String, dynamic>{
        'v': 1,
        'messages': <Map<String, dynamic>>[
          <String, dynamic>{
            'message_id': 'msg_1',
            'role': 'assistant',
            'content': 'Hola',
            'is_tainted': false,
            'created_at': '2026-12-29T10:00:01Z',
          },
        ],
        'next_cursor': null,
      };
    } else if (req.method == 'POST' && path == '/api/v1/conversations/conv_1/fork-clean') {
      body = <String, dynamic>{
        'conversation_id': 'conv_clean_2',
        'is_tainted': false,
        'created_at': '2026-12-29T10:01:00Z',
      };
    } else if (req.method == 'GET' && path == '/api/v1/memories') {
      body = <String, dynamic>{
        'v': 1,
        'memories': <Map<String, dynamic>>[
          <String, dynamic>{
            'memory_id': 'mem_1',
            'content': 'Prefiere respuestas cortas',
            'confirmed': true,
            'updated_at': '2026-12-29T10:00:02Z',
          },
        ],
        'next_cursor': null,
      };
    } else if (req.method == 'PATCH' && path == '/api/v1/memories') {
      body = <String, dynamic>{
        'memory_id': 'mem_1',
        'content': 'Nuevo texto',
        'confirmed': true,
        'updated_at': '2026-12-29T10:02:00Z',
      };
    } else if (req.method == 'GET' && path == '/api/v1/rules') {
      body = <String, dynamic>{
        'v': 1,
        'rules_json': <String>['{"rule_id":"r1","max_autonomy_level":"L1"}'],
        'next_cursor': null,
      };
    } else if (req.method == 'POST' && path == '/api/v1/reports/ai-abuse') {
      body = <String, dynamic>{
        'v': 1,
        'report_id': 'rep_1',
        'status': 'accepted',
      };
    } else if (req.method == 'POST' && path == '/api/v1/ws/ticket') {
      body = <String, dynamic>{
        'v': 1,
        'ticket': 'tkt_loopback_1',
        'ttl_secs': 30,
      };
    } else {
      body = <String, dynamic>{'v': 1, 'status': 'ok'};
    }
    req.response.write(jsonEncode(body));
    await req.response.close();
  }
}
