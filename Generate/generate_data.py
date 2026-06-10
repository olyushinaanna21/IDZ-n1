"""
Модуль для генерации тестовых данных конфигураций маршрутизаторов
Использует библиотеку Faker для генерации ip-адресов, времени
"""

import json
import random
from faker import Faker


fake = Faker('ru_RU')

def generate_configs(count=1000, output_file="../data/configs_line.json"):
    """
    Генерирует указанное количество конфигураций и сохраняет в JSON файл в формате JSON Line
    Args:
        count: количество конфигураций
        output_file: путь к выходному файлу
    """
    configs = []

    for i in range(count):
        #генерация интерфейсов 2-5
        num_interfaces = random.randint(2, 5)
        #ключ - имя интерфейса, значение - параметры
        interfaces = {}


        iface_types = ["GigabitEthernet", "FastEthernet", "Ethernet"]

        for j in range(num_interfaces):
            iface_name = f"{random.choice(iface_types)}{random.randint(0, 3)}/{random.randint(0, 3)}"
            status = random.choice(["up", "down"])

            interfaces[iface_name] = {
                "ip": fake.ipv4_private() if status == "up" else "0.0.0.0",
                "status": status,
                "acl_in": random.choice([None, "ALLOW_HTTP", "ALLOW_SSH", "DENY_ALL"]),
                "traffic_in_mb": random.randint(0, 5000) if status == "up" else 0,
                "traffic_out_mb": random.randint(0, 5000) if status == "up" else 0
            }


        #создание статических маршрутов 0-4
        num_static = random.randint(0, 4)
        static_routes = []
        for _ in range(num_static):
            network_parts = fake.ipv4_private().split('.')
            network = f"{network_parts[0]}.{network_parts[1]}.{network_parts[2]}.0/24"

            static_routes.append({
                "destination": network,
                "next_hop": fake.ipv4_private(),
                "metric": random.randint(1, 10)
            })

        #создание заблокированных айпи 0-8
        blocked_ips = [fake.ipv4_private() for _ in range(random.randint(0, 8))]


        #полная конфигурация
        config = {
            "hostname": f"Router{i + 1}",
            "interfaces": interfaces,
            "routing": {
                "static": static_routes,
                "dynamic_routes": random.randint(50, 250),
                "total_routes": 0
            },
            "snmp": {
                "community": random.choice(["public", "private", "secret"]),
                "access": random.choice(["read-only", "read-write"])
            },
            "security": {
                "failed_logins": random.randint(0, 150),
                "last_attack_timestamp": fake.iso8601(),
                "blocked_ips": blocked_ips
            },
            "uptime_seconds": random.randint(86400, 94608000),
            "cpu_usage": round(random.uniform(10.0, 95.0), 1),
            "memory_usage": round(random.uniform(20.0, 90.0), 1)
        }

        config["routing"]["total_routes"] = config["routing"]["dynamic_routes"] + len(config["routing"]["static"])

        configs.append(config)

    with open(output_file, 'w', encoding='utf-8') as f:
        for config in configs:
            f.write(json.dumps(config, ensure_ascii=False) + '\n')#каждая конфигурация в своей строке

    return configs


if __name__ == "__main__":
    generate_configs(1000)