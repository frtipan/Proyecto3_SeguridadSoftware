import os
import time
import pandas as pd
from scapy.all import sniff

# Configuración
LOG_FILE = "/var/log/auth.log"
OUTPUT_CSV = "datos_sistema.csv"
INTERVALO = 2  # Medir cada 2 segundos

paquetes_contados = 0
conexiones_syn = 0

def procesar_paquete(pkt):
    global paquetes_contados, conexiones_syn
    paquetes_contados += 1
    # Detectar flags SYN (común en escaneos de nmap)
    if pkt.haslayer('TCP') and pkt['TCP'].flags == 'S':
        conexiones_syn += 1

def contar_logins_fallidos():
    if not os.path.exists(LOG_FILE):
        return 0
    try:
        # Cuenta cuántas veces aparece "failure" o "Failed" en los logs de auth
        with open(LOG_FILE, 'r') as f:
            contenido = f.read()
            return contenido.lower().count("failed") + contenido.lower().count("failure")
    except:
        return 0

print("=== CAPTURANDO LÍNEA BASE Y TRÁFICO (Presiona Ctrl+C para detener) ===")
datos = []
logins_fallidos_anterior = contar_logins_fallidos()

try:
    while True:
        paquetes_contados = 0
        conexiones_syn = 0
        
        # Escuchar la red durante el intervalo de tiempo establecido
        sniff(timeout=INTERVALO, prn=procesar_paquete, store=0)
        
        logins_actuales = contar_logins_fallidos()
        nuevos_fallos = max(0, logins_actuales - logins_fallidos_anterior)
        logins_fallidos_anterior = logins_actuales
        
        # Guardar métricas del intervalo
        datos.append({
            "paquetes_por_seg": paquetes_contados / INTERVALO,
            "conexiones_syn_por_seg": conexiones_syn / INTERVALO,
            "logins_fallidos": nuevos_fallos
        })
        print(f"Registrado -> Pkts/s: {paquetes_contados/INTERVALO} | SYNs/s: {conexiones_syn/INTERVALO} | Fallos Auth: {nuevos_fallos}")

except KeyboardInterrupt:
    print("\n=== Captura finalizada. Guardando datos... ===")
    df = pd.DataFrame(datos)
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"Archivo guardado con éxito como: {OUTPUT_CSV}")