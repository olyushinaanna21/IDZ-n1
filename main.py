"""
Главный модуль для анализа конфигураций маршрутизаторов
Запускает анализ всех 1000 конфигураций из data/configs_line.json
"""

import json
import os
from collections import Counter
from Analyzer.analyzer import Config


def analyze_all_configs():
    """Анализирует все 1000 конфигураций из сгенерированного файла и выводит статистику"""

    configs_file = "data/configs_line.json"

    #существование файла
    if not os.path.exists(configs_file):
        print(f"Файл {configs_file} не найден")
        return


    total_routers = 0 #всего маршрутизаторов
    vulnerable_snmp = 0 #число уязвимых по снмп
    invalid_routes = 0 # неверным общим количесвтвом
    total_traffic = 0 #общий трафик
    total_up = 0 #всего в статусе ап
    total_down = 0 #всего в статусе давн
    total_with_acl = 0 #с асл
    total_deny_all = 0 #без асл
    total_metric_sum = 0 #сумма всех метрик
    total_static_count = 0 #сумма статических маршрутов
    total_uptime = 0 #общее время работы в днях
    total_cpu = 0 #общая нагрузка спу
    total_memory = 0 #общая память
    all_subnets = [] #список всех подсетей для топ 3

    #генератор читает по одной конфигурации(строке)
    for idx, config_dict in enumerate(Config.read_configs_generator(configs_file), 1):
        total_routers = idx
        analyzer = Config(config_dict)

        #SNMP уязвимость
        if analyzer.is_snmp_vulnerable:
            vulnerable_snmp += 1

        #неверные маршруты
        if not analyzer.total_routes()['valid']:
            invalid_routes += 1

        #трафик
        traffic = analyzer.get_traffic()
        total_traffic += traffic['total_traffic_mb']

        #статусы интерфейсов
        status = analyzer.get_interface_status()
        total_up += status['up']
        total_down += status['down']


        #асл настройки
        acl = analyzer.get_acl()
        total_with_acl += acl['with_acl']
        total_deny_all += acl['with_deny_all']

        #метрики статических маршрутов
        routes = analyzer.get_static_routes()
        total_metric_sum += routes['total_metric']
        total_static_count += routes['count']

        #заблокированные айпи
        blocked = analyzer.get_blocked_ip()
        for subnet, count in blocked['top_3_subnets']:
            all_subnets.extend([subnet] * count) # ['192.168', '192.168', '192.168']


        #время работы и нагрузка
        total_uptime += analyzer.uptime_days
        load = analyzer.get_load()
        total_cpu += load['cpu_usage']
        total_memory += load['memory_usage']


    subnet_counter = Counter(all_subnets)
    top_3_subnets_all = subnet_counter.most_common(3)

    total_interfaces = total_up + total_down




    summary = {
        "total_routers": total_routers,
        "vulnerable_snmp_count": vulnerable_snmp,
        "vulnerable_snmp_percent": round(vulnerable_snmp / total_routers * 100, 2),
        "invalid_routes_count": invalid_routes,
        "total_traffic_mb": total_traffic,
        "total_up_interfaces": total_up,
        "total_down_interfaces": total_down,
        "up_percent": round(total_up / total_interfaces * 100, 2) if total_interfaces > 0 else 0,
        "total_with_acl": total_with_acl,
        "total_with_deny_all": total_deny_all,
        "total_static_routes": total_static_count,
        "total_metric_sum": total_metric_sum,
        "avg_metric": round(total_metric_sum / total_static_count, 2) if total_static_count > 0 else 0,
        "top_3_subnets": [[s, c] for s, c in top_3_subnets_all],
        "avg_uptime_days": round(total_uptime / total_routers, 2),
        "avg_cpu_usage": round(total_cpu / total_routers, 2),
        "avg_memory_usage": round(total_memory / total_routers, 2)
    }

    with open("data/summary_report.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print("Сохранён общий отчёт")


if __name__ == "__main__":
    analyze_all_configs()