"""
Модуль для тестирования класса Config с использованием pytest
"""

import pytest
import json
import tempfile
import os
from Analyzer.analyzer import Config



def create_test_config():
    """Создание тестовой конфигурации для позитивных тестов"""
    return {
        "hostname": "TestRouter",
        "interfaces": {
            "GigabitEthernet0/0": {
                "ip": "192.168.1.1",
                "status": "up",
                "acl_in": "ALLOW_HTTP",
                "traffic_in_mb": 100,
                "traffic_out_mb": 50
            },
            "GigabitEthernet0/1": {
                "ip": "0.0.0.0",
                "status": "down",
                "acl_in": None,
                "traffic_in_mb": 0,
                "traffic_out_mb": 0
            }
        },
        "routing": {
            "static": [
                {"destination": "0.0.0.0/0", "next_hop": "10.0.0.1", "metric": 1},
                {"destination": "192.168.10.0/24", "next_hop": "10.0.0.2", "metric": 2}
            ],
            "dynamic_routes": 100,
            "total_routes": 102
        },
        "snmp": {"community": "public", "access": "read-only"},
        "security": {
            "failed_logins": 10,
            "last_attack_timestamp": "2025-01-01",
            "blocked_ips": ["192.168.1.100", "192.168.1.101", "10.0.0.50"]
        },
        "uptime_seconds": 86400,
        "cpu_usage": 45.5,
        "memory_usage": 62.3
    }



def create_config_without_snmp():
    """Создание конфигурацию без SNMP"""
    config = create_test_config()
    del config["snmp"]
    return config




def test_create_config():
    """Тест конструктора: создание объекта Config с правильной конфигурацией"""
    config = create_test_config()
    analyzer = Config(config)
    assert analyzer.hostname == "TestRouter"


def test_create_empty_config():
    """Тест конструктора: создание объекта Config без параметров"""
    analyzer = Config()
    assert analyzer.hostname == "Unknown"


def test_create_none_config():
    """Тест конструктора: создание объекта Config с None"""
    analyzer = Config(None)
    assert analyzer._config == {}





def test_uptime_days():
    """Тест свойств property: время работы в днях"""
    config = create_test_config()
    analyzer = Config(config)
    assert analyzer.uptime_days == 1.0


def test_uptime_days_zero():
    """Тест свойств property: время работы 0 дней"""
    analyzer = Config({})
    assert analyzer.uptime_days == 0.0


def test_hostname():
    """Тест свойств property: получение имени хоста"""
    config = create_test_config()
    analyzer = Config(config)
    assert analyzer.hostname == "TestRouter"


def test_hostname_default():
    """Тест свойств property: имя хоста по умолчанию"""
    analyzer = Config({})
    assert analyzer.hostname == "Unknown"


def test_is_snmp_vulnerable_true():
    """Тест свойств property: SNMP уязвим (community = public)"""
    config = create_test_config()
    analyzer = Config(config)
    assert analyzer.is_snmp_vulnerable == True


def test_is_snmp_vulnerable_false():
    """Тест свойств property: SNMP не уязвим (community = private)"""
    config = create_test_config()
    config["snmp"]["community"] = "private"
    analyzer = Config(config)
    assert analyzer.is_snmp_vulnerable == False


def test_is_snmp_vulnerable_no_snmp():
    """Тест свойств property: SNMP отсутствует в конфигурации"""
    config = create_config_without_snmp()
    analyzer = Config(config)
    assert analyzer.is_snmp_vulnerable == False







def test_interface_up():
    """Тест interface_up: изменение статуса интерфейса на up"""
    config = create_test_config()
    analyzer = Config(config)

    result = analyzer.interface_up("GigabitEthernet0/1", "10.0.0.100")

    assert result == True
    assert analyzer._config["interfaces"]["GigabitEthernet0/1"]["status"] == "up"
    assert analyzer._config["interfaces"]["GigabitEthernet0/1"]["ip"] == "10.0.0.100"


def test_interface_up_not_found():
    """Тест interface_up: изменение несуществующего интерфейса"""
    config = create_test_config()
    analyzer = Config(config)

    result = analyzer.interface_up("NonExistent", "10.0.0.100")

    assert result == False


def test_interface_up_empty_config():
    """Тест interface_up: изменение интерфейса в пустой конфигурации"""
    analyzer = Config({})

    result = analyzer.interface_up("GigabitEthernet0/0", "10.0.0.100")

    assert result == False







def test_add_interface():
    """Тест add_interface: добавление нового интерфейса"""
    config = create_test_config()
    analyzer = Config(config)

    result = analyzer.add_interface("GigabitEthernet0/2", "192.168.2.1", "up")

    assert result == True
    assert "GigabitEthernet0/2" in analyzer._config["interfaces"]
    assert analyzer._config["interfaces"]["GigabitEthernet0/2"]["ip"] == "192.168.2.1"


def test_add_interface_no_interfaces():
    """Тест add_interface: добавление интерфейса когда нет ключа interfaces"""
    analyzer = Config({"hostname": "Test"})

    result = analyzer.add_interface("GigabitEthernet0/0", "192.168.1.1")

    assert result == True
    assert "interfaces" in analyzer._config







def test_fix_snmp_public():
    """Тест fix_snmp_public: исправление SNMP public на private."""
    config = create_test_config()
    analyzer = Config(config)

    result = analyzer.fix_snmp_public()

    assert result == True
    assert analyzer._config["snmp"]["community"] == "private"
    assert analyzer._original_snmp == "public"


def test_fix_snmp_public_already_private():
    """Тест fix_snmp_public: SNMP уже private, ничего не меняется"""
    config = create_test_config()
    config["snmp"]["community"] = "private"
    analyzer = Config(config)

    result = analyzer.fix_snmp_public()

    assert result == False
    assert analyzer._config["snmp"]["community"] == "private"







def test_get_traffic():
    """Тест get_traffic: подсчёт трафика"""
    config = create_test_config()
    analyzer = Config(config)

    traffic = analyzer.get_traffic()

    assert traffic['total_traffic_mb'] == 150
    assert traffic['total_in_mb'] == 100
    assert traffic['total_out_mb'] == 50
    assert traffic['busiest_interface'] == "GigabitEthernet0/0"


def test_get_traffic_empty():
    """Тест get_traffic: подсчёт трафика в пустой конфигурации"""
    analyzer = Config({})

    traffic = analyzer.get_traffic()

    assert traffic['total_traffic_mb'] == 0
    assert traffic['total_in_mb'] == 0
    assert traffic['total_out_mb'] == 0
    assert traffic['busiest_interface'] == None








def test_get_interface_status():
    """Тест get_interface_status: подсчёт статусов интерфейсов"""
    config = create_test_config()
    analyzer = Config(config)

    status = analyzer.get_interface_status()

    assert status['up'] == 1
    assert status['down'] == 1
    assert status['up_percent'] == 50.0



def test_get_interface_status_empty():
    """Тест get_interface_status: подсчёт статусов в пустой конфигурации"""
    analyzer = Config({})

    status = analyzer.get_interface_status()

    assert status['up'] == 0
    assert status['down'] == 0
    assert status['up_percent'] == 0.0


def test_get_interface_status_all_up():
    """Тест get_interface_status: все интерфейсы в статусе up"""
    config = create_test_config()
    for iface in config["interfaces"].values():
        iface["status"] = "up"
    analyzer = Config(config)

    status = analyzer.get_interface_status()

    assert status['up'] == 2
    assert status['down'] == 0
    assert status['up_percent'] == 100.0








def test_get_acl():
    """Тест get_acl: подсчёт интерфейсов с ACL"""
    config = create_test_config()
    analyzer = Config(config)

    acl = analyzer.get_acl()

    assert acl['with_acl'] == 1
    assert acl['with_deny_all'] == 0


def test_get_acl_empty():
    """Тест get_acl: подсчёт ACL в пустой конфигурации"""
    analyzer = Config({})

    acl = analyzer.get_acl()

    assert acl['with_acl'] == 0
    assert acl['with_deny_all'] == 0


def test_get_acl_with_deny_all():
    """Тест get_acl: интерфейс с DENY_ALL"""
    config = create_test_config()
    config["interfaces"]["GigabitEthernet0/2"] = {
        "ip": "10.0.0.1",
        "status": "up",
        "acl_in": "DENY_ALL",
        "traffic_in_mb": 0,
        "traffic_out_mb": 0
    }
    analyzer = Config(config)

    acl = analyzer.get_acl()

    assert acl['with_acl'] == 2
    assert acl['with_deny_all'] == 1









def test_get_static_routes():
    """Тест get_static_routes: подсчёт суммы и средней метрики"""
    config = create_test_config()
    analyzer = Config(config)

    routes = analyzer.get_static_routes()

    assert routes['total_metric'] == 3
    assert routes['avg_metric'] == 1.5
    assert routes['count'] == 2


def test_get_static_routes_empty():
    """Тест get_static_routes: нет статических маршрутов"""
    config = create_test_config()
    config["routing"]["static"] = []
    config["routing"]["total_routes"] = 100
    analyzer = Config(config)

    routes = analyzer.get_static_routes()

    assert routes['total_metric'] == 0
    assert routes['avg_metric'] == 0
    assert routes['count'] == 0







def test_total_routes_valid():
    """Тест total_routes: total_routes соответствует рассчитанному"""
    config = create_test_config()
    analyzer = Config(config)

    result = analyzer.total_routes()

    assert result['valid'] == True
    assert result['total_routes'] == 102
    assert result['calculated'] == 102


def test_total_routes_invalid():
    """Тест total_routes: total_routes не соответствует рассчитанному"""
    config = create_test_config()
    config["routing"]["total_routes"] = 200
    analyzer = Config(config)

    result = analyzer.total_routes()

    assert result['valid'] == False
    assert result['total_routes'] == 200
    assert result['calculated'] == 102







def test_get_blocked_ip():
    """Тест get_blocked_ip: подсчёт заблокированных ip"""
    config = create_test_config()
    analyzer = Config(config)

    blocked = analyzer.get_blocked_ip()

    assert blocked['total_blocked'] == 3
    assert len(blocked['top_3_subnets']) == 2


def test_get_blocked_ip_empty():
    """Тест get_blocked_ip: нет заблокированных ip"""
    config = create_test_config()
    config["security"]["blocked_ips"] = []
    analyzer = Config(config)

    blocked = analyzer.get_blocked_ip()

    assert blocked['total_blocked'] == 0
    assert blocked['top_3_subnets'] == []




def test_get_load():
    """Тест get_load и uptime_days: получение загрузки CPU и Memory"""
    config = create_test_config()
    analyzer = Config(config)

    load = analyzer.get_load()

    assert load['cpu_usage'] == 45.5
    assert load['memory_usage'] == 62.3


def test_get_load_empty():
    """Тест get_load и uptime_days: получение загрузки из пустой конфигурации"""
    analyzer = Config({})

    load = analyzer.get_load()

    assert load['cpu_usage'] == 0
    assert load['memory_usage'] == 0






def test_read_configs_generator():
    """Тест генератора: чтение конфигураций из правильного файла"""
    test_file = "test_valid.json"
    with open(test_file, 'w', encoding='utf-8') as f:
        f.write('{"hostname": "Router1"}\n')
        f.write('{"hostname": "Router2"}\n')
        f.write('{"hostname": "Router3"}\n')

    configs = list(Config.read_configs_generator(test_file))

    assert len(configs) == 3
    assert configs[0]["hostname"] == "Router1"
    assert configs[1]["hostname"] == "Router2"
    assert configs[2]["hostname"] == "Router3"

    os.remove(test_file)


def test_read_configs_generator_empty_file():
    """Тест генератора: чтение из пустого файла"""
    test_file = "test_empty.json"
    with open(test_file, 'w', encoding='utf-8') as f:
        f.write('')

    configs = list(Config.read_configs_generator(test_file))

    assert len(configs) == 0

    os.remove(test_file)


def test_read_configs_generator_file_not_found():
    """Тест генератора: файл не найден (исключение)"""
    with pytest.raises(FileNotFoundError):
        list(Config.read_configs_generator("non_existent_file.json"))


def test_read_configs_generator_invalid_json():
    """Тест генератора: повреждённый JSON (исключение)"""
    test_file = "test_broken.json"
    with open(test_file, 'w', encoding='utf-8') as f:
        f.write('{"hostname": "Router1"\n')
        f.write('{"hostname": "Router2"}\n')

    with pytest.raises(json.JSONDecodeError):
        list(Config.read_configs_generator(test_file))

    os.remove(test_file)








def test_to_dict():
    """Тест сериализации: сериализация объекта в словарь"""
    config = create_test_config()
    analyzer = Config(config)

    data = analyzer.to_dict()

    assert 'config' in data
    assert 'original_snmp' in data
    assert 'timestamp' in data
    assert 'class_name' in data
    assert data['class_name'] == 'Config'


def test_from_dict():
    """Тест десериализации: восстановление объекта из словаря"""
    config = create_test_config()
    analyzer = Config(config)
    analyzer._original_snmp = "public"

    data = analyzer.to_dict()
    restored = Config.from_dict(data)

    assert restored.hostname == analyzer.hostname
    assert restored._original_snmp == analyzer._original_snmp


def test_save_and_load_state():
    """Тест: сохранение и загрузка состояния"""
    config = create_test_config()
    analyzer = Config(config)
    analyzer._original_snmp = "public"

    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        temp_file = f.name

    analyzer.save_state(temp_file)
    loaded = Config.load_state(temp_file)

    assert loaded.hostname == analyzer.hostname
    assert loaded._original_snmp == analyzer._original_snmp

    os.unlink(temp_file)







def test_generate_full_analysis_report():
    """Тест отчета: генерация полного отчёта"""
    config = create_test_config()
    analyzer = Config(config)

    report = analyzer.generate_full_analysis_report()

    assert 'report_metadata' in report
    assert 'task1_set_interface_up' in report
    assert 'task2_add_interface' in report
    assert 'task3_snmp_security' in report
    assert 'task4_traffic_stats' in report
    assert 'task5_interface_status' in report
    assert 'task6_acl_stats' in report
    assert 'task7_static_routes_metric' in report
    assert 'task8_total_routes_validation' in report
    assert 'task9_blocked_ips_stats' in report
    assert 'task10_system_stats' in report


def test_save_report():
    """Тест отчета: сохранение отчёта в файл"""
    config = create_test_config()
    analyzer = Config(config)

    test_file = "test_report.json"
    analyzer.save_report(test_file)

    assert os.path.exists(test_file)

    with open(test_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    assert 'report_metadata' in data

    os.remove(test_file)