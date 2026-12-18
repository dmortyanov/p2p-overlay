# Этап 8: Экспериментальное исследование и аналитический отчёт

## 1. План эксперимента (E8-1, E8-2)

Все серии выполнены на реальных изолированных Docker-контейнерах (`p2p-netem` поверх `p2p-test`, бинарник `/app/build/p2p_node`) с автоматическим сохранением манифеста [`results/stage8/manifest.json`](../results/stage8/manifest.json) и неизменяемых сырых файлов CSV в `results/stage8/`.

- **Фиксируемые параметры стенда:** $N = 10$ (серии Этапа 8) и $N = 21$ (масштаб Этапа 7), $k = 4$, $\alpha = 3$, $R = 3$, `connect_timeout_ms = 5000`, `io_timeout_ms = 10000`, `record_ttl_sec = 180`, схема bootstrap `tree` (для `lookups_30.csv` также `ring`).
- **Скрипт генерации сырых данных:** [`scripts/run_stage8_experiments.py`](../scripts/run_stage8_experiments.py).
- **Скрипт статистической обработки и построения графиков:** [`scripts/analyze_stage8.py`](../scripts/analyze_stage8.py) (использует только неизменённые CSV из `results/stage8/`).

## 2. Сводная статистика (E8-5, E8-7)

> Примечание по квантилям (E8-7): 95-й процентиль (`p95`) рассчитывается только для выборок объёмом $n \ge 20$. Для выборок $n = 5$ и $n = 15$ указываются только `Min`, `Median`, `Mean`, `Max`; `p99` не приводится.

| Серия / метрика | n | Ед. | Min | Median | Mean | Max | p95 (при n≥20) | Сырой файл |
|---|---:|---|---:|---:|---:|---:|---:|---|
| Холодная сходимость ($N=10$, `tree`) | 5 | мс | 7390.0 | 7594.0 | 7571.8 | 7688.0 | — | `convergence_runs.csv` |
| Длительность DHT `lookup` | 30 | мс | 0.0 | 1.0 | 0.8 | 4.0 | 3.1 | `lookups_30.csv` |
| Число RPC на `lookup` | 30 | RPC | 6.0 | 7.0 | 7.3 | 9.0 | 9.0 | `lookups_30.csv` |
| Поиск после отказа хранителя (`FIND_VALUE`) | 5 | мс | 5000.0 | 5001.0 | 5001.0 | 5003.0 | — | `keeper_failures.csv` |
| Автопереключение туннеля (отказ релея) | 5 | мс | 5172.0 | 5188.0 | 5187.6 | 5203.0 | — | `relay_failures.csv` |
| Доставка E2E-сообщения (3 хопа) | 30 | мс | 140.0 | 171.5 | 171.37 | 281.0 | 203.0 | `messages_30.csv` |
| `Lookup`: baseline (0 мс, 0%) | 15 | мс | 0.0 | 0.0 | 0.27 | 1.0 | — | `netem_comparison.csv` |
| `Lookup`: `tc netem` (40 мс, 5% потерь) | 15 | мс | 161.0 | 247.0 | 291.87 | 552.0 | — | `netem_comparison.csv` |
| Туннель 3-хоп: baseline (0 мс, 0%) | 15 | мс | 141.0 | 171.0 | 164.6 | 218.0 | — | `netem_comparison.csv` |
| Туннель 3-хоп: `tc netem` (40 мс, 5% потерь) | 15 | мс | 469.0 | 735.0 | 744.87 | 1344.0 | — | `netem_comparison.csv` |

Успешность по всем сериям:
- Точность `lookup`: `30/30` (в `N=21` Stage 7 — `35/35` неизвестных заранее многошаговых поисков).
- Отказы хранителя: `5/5` успешных `FIND_VALUE` после `docker stop` хранителя.
- Отказы ретранслятора: `5/5` успешных автоматических перестроений и доставок после `docker stop` активного релея.
- Доставка E2E-сообщений через 3-хоповый туннель: `30/30`.
- `tc netem` (40 мс, 5% потерь): `15/15` lookup и `15/15` туннельных доставок завершены успешно.

## 3. Графики

- ![Сходимость и контакты](../results/stage8/charts/fig1_convergence_and_contacts.png)
- ![Распределение DHT lookup](../results/stage8/charts/fig2_lookup_distribution.png)
- ![Сообщения через 3-хоповый туннель и восстановление](../results/stage8/charts/fig3_tunnel_messages_and_failover.png)
- ![Сравнение baseline и tc netem](../results/stage8/charts/fig4_netem_comparison.png)

## 4. Интерпретация, ограничения и угрозы валидности (E8-6)

1. **Время восстановления (~5.0–5.2 с):** при жёстком `docker stop` узла без TCP FIN/RST срабатывает `connect_timeout_ms = 5000` мс на первом обращении к упавшему узлу (либо таймаут доставки), после чего система примерно за `~188` мс перестраивает 3-хоповый маршрут и доставляет сообщение.
2. **Влияние `tc netem` (40 мс, 5% потерь):** медианная задержка 3-хопового туннеля выросла со `171` мс до `735` мс (~4.3×), что согласуется с суммой RTT по цепочке $\text{Src} \to R_1 \to R_2 \to R_3 \to \text{Dst}$ и обратно (`TUNNEL_ACK`) при повторных TCP-передачах на 5% потерь.
3. **Ограничения эксперимента:**
   - Серии Этапа 8 запускались на одном хосте (Docker bridge в WSL2), где базовый RTT `< 1` мс; реальные WAN-задержки эмулировались только через `tc netem`.
   - При $N = 10$ в серии `lookups_30.csv` часть пар (`17/30`) уже присутствовала в локальной таблице после сходимости, поэтому подтверждение многопереходности для $\ge 30$ строго неизвестных заранее целей опирается на прогон $N = 21$ в Этапе 7 (`35/35` в `results/stage7/lookup_metrics.json`).
   - В модели угроз система не защищает от глобального пассивного наблюдателя, контролирующего все сегменты сети одновременно (корреляция таймингов).

## 5. Матрица прослеживаемости (E9-4)

| Требование | Реализация | Тест | Данные / Артефакт |
|---|---|---|---|
| Потоковое кадрирование 24B и защита от склейки/разбиения | `src/transport/frame.cpp` (`FrameParser`) | `test_frame`, `test_negative_transport` | `tests/unit/test_frame.cpp` |
| Криптографический `NodeID` + проверка подлинности при контакте | `src/identity/node_id.cpp`, `src/node.cpp` (`PING`/`PONG`) | `test_node_id`, `test_negative_identity` | `tests/negative/test_negative_identity.cpp` |
| Kademlia DHT ($k=4$, $\alpha=3$, `async_lookup`, LRU) | `src/dht/routing_table.cpp`, `lookup_engine.cpp` | `test_k_bucket`, `test_lookup`, `test_lru_scenarios`, `test_n21_scale` | `results/stage7/non_degeneracy_report.json` |
| Подписанные записи DHT, кворум $R=3$, `FIND_VALUE`, отказ хранителя | `src/dht/node_record.cpp`, `record_store.cpp`, `src/node.cpp` | `test_node_record`, `test_record_store`, `test_dht_storage` | `results/stage8/keeper_failures.csv` |
| Собственный AKE (X25519 + Ed25519 + HKDF + ChaCha20-Poly1305) | `src/security/secure_session.cpp`, `tcp_connection.cpp` | `test_ake`, `test_negative_ake`, `test_ake_integration` | `results/tunnel_traffic.pcap` |
| 3-хоповые туннели + E2E + автопереключение при отказе релея | `src/tunnel/tunnel_manager.cpp`, `onion_packet.cpp`, `node.cpp` | `test_onion_packet`, `test_negative_tunnel`, `test_tunnel_integration` | `results/tunnel_pcap_verification.json`, `results/stage8/relay_failures.csv` |
| E2E сообщения и блочная передача файлов SHA-256 | `src/app/message_service.cpp`, `file_transfer.cpp` | `test_app_messages`, `test_file_chunker`, `test_app_integration` | `results/stage8/messages_30.csv` |
| Деградация `tc netem` и статистика | `scripts/run_stage8_experiments.py`, `analyze_stage8.py` | Прогон в Docker (`--cap-add=NET_ADMIN`) | `results/stage8/summary_table.md`, `charts/` |
