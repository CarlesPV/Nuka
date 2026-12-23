"""
Script de referencia y prueba de la skill docx-generator.

Genera un informe tecnico realista y completo:
'Arquitectura Objetivo y Plan de Migracion a Entorno Cloud y Observabilidad'
incluyendo portada minimalista ejecutiva, ficha tecnica y control de versiones,
indice automatico actualizable, tablas modernas, 4 tipos de callout, graficos
de datos, diagrama de arquitectura, bloque tecnico de configuracion, glosario
y referencias.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Anadir carpeta scripts/ al path de importacion
SKILL_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL_ROOT / "scripts"))

from chart_utils import (
    PALETTE,
    create_architecture_flow_diagram,
    create_grouped_bar_chart,
    create_line_trend_chart,
)
from docx_builder import DocxBuilder


def generate_visual_assets(assets_dir: Path) -> dict:
    assets_dir.mkdir(parents=True, exist_ok=True)
    paths = {}

    # Figura 1: Diagrama de arquitectura objetivo por capas
    arch_path = assets_dir / "fig1_arquitectura_cloud.png"
    layers = [
        {
            "name": "Capa de Perímetro y Acceso",
            "bg": "#F0F6FC",
            "border": "#2B5B84",
            "nodes": [
                {"id": "dns", "title": "DNS Anycast + CDN", "subtitle": "Enrutamiento geodistribuido", "color": PALETTE["primary_dark"]},
                {"id": "waf", "title": "WAF y Protección DDoS", "subtitle": "TLS 1.3 y reglas OWASP", "color": PALETTE["primary_mid"]},
                {"id": "apigw", "title": "API Gateway", "subtitle": "OAuth2 / OIDC y cuotas", "color": PALETTE["accent_teal"]},
            ],
        },
        {
            "name": "Capa de Cómputo y Aplicación (Multi-AZ)",
            "bg": "#F8FAFC",
            "border": "#1B365D",
            "nodes": [
                {"id": "k8s_core", "title": "Clúster Kubernetes Core", "subtitle": "Microservicios API y negocio", "color": PALETTE["primary_dark"]},
                {"id": "workers", "title": "Procesamiento Asíncrono", "subtitle": "Colas de eventos y workers", "color": PALETTE["primary_mid"]},
                {"id": "iam", "title": "Gestión de Secretos", "subtitle": "KMS + rotación automática", "color": PALETTE["accent_teal"]},
            ],
        },
        {
            "name": "Capa de Datos y Persistencia Gestionada",
            "bg": "#F0FDFA",
            "border": "#0E7490",
            "nodes": [
                {"id": "pg", "title": "PostgreSQL Multi-AZ", "subtitle": "Réplica síncrona + PITR", "color": PALETTE["primary_dark"]},
                {"id": "redis", "title": "Caché Redis Cluster", "subtitle": "Sesiones y baja latencia", "color": PALETTE["accent_teal"]},
                {"id": "obj", "title": "Almacenamiento Objetos", "subtitle": "Versionado y cifrado KMS", "color": PALETTE["primary_mid"]},
            ],
        },
        {
            "name": "Plano Transversal de Observabilidad y Gobierno",
            "bg": "#F8FAFC",
            "border": "#475569",
            "nodes": [
                {"id": "otel", "title": "Colector OpenTelemetry", "subtitle": "Trazas, métricas y logs", "color": PALETTE["accent_cyan"]},
                {"id": "prom", "title": "Grafana + Alertmanager", "subtitle": "Paneles SLO y avisos P1", "color": PALETTE["primary_mid"]},
                {"id": "siem", "title": "SIEM y Auditoría", "subtitle": "Retención inmutable 365 d", "color": PALETTE["slate_mid"]},
            ],
        },
    ]
    connections = [
        ("dns", "waf", ""),
        ("waf", "apigw", ""),
        ("apigw", "k8s_core", "HTTPS / mTLS"),
        ("k8s_core", "workers", ""),
        ("k8s_core", "pg", "SQL TLS"),
        ("k8s_core", "redis", ""),
        ("workers", "obj", "Batch"),
        ("k8s_core", "otel", "OTLP"),
        ("pg", "otel", "Métricas"),
        ("otel", "prom", ""),
        ("prom", "siem", ""),
    ]
    create_architecture_flow_diagram(
        title="Arquitectura Objetivo Multi-AZ con Plano Unificado de Observabilidad",
        layers=layers,
        connections=connections,
        output_path=str(arch_path),
    )
    paths["arch"] = str(arch_path)

    # Figura 2: Comparativa de Coste Total de Propiedad (TCO) anualizado
    tco_path = assets_dir / "fig2_comparativa_tco.png"
    create_grouped_bar_chart(
        categories=["Cómputo y HW", "Licencias BD", "Operación y SRE", "Backup y DR", "Energía / CPD"],
        series={
            "Entorno On-Premise Actual (k EUR/año)": [148, 86, 124, 52, 44],
            "Arquitectura Cloud Objetivo (k EUR/año)": [102, 58, 76, 28, 8],
        },
        title="Comparativa de Coste Anual por Partida: On-Premise vs. Cloud (k EUR)",
        ylabel="Miles de euros anuales (k EUR)",
        output_path=str(tco_path),
        value_suffix="k",
    )
    paths["tco"] = str(tco_path)

    # Figura 3: Evolucion proyectada de latencia p95 y tasa de error por fase
    perf_path = assets_dir / "fig3_evolucion_latencia.png"
    create_line_trend_chart(
        x_labels=["Línea Base", "Fase 1\nFundación", "Fase 2\nPiloto", "Fase 3\nCore API", "Fase 4\nCierre"],
        series={
            "Latencia p95 API Core (ms)": [420, 390, 265, 165, 118],
            "Tiempo medio de recuperación MTTR (min)": [145, 110, 68, 32, 18],
        },
        title="Evolución Esperada de Latencia p95 y MTTR a lo Largo de las Fases",
        ylabel="Milisegundos (ms) / Minutos (min)",
        output_path=str(perf_path),
    )
    paths["perf"] = str(perf_path)

    return paths


def build_report(output_docx: Path) -> Path:
    assets_dir = output_docx.parent / "_assets_sample"
    figs = generate_visual_assets(assets_dir)

    doc = DocxBuilder(lang="es-ES")
    doc.setup_header_footer(
        doc_title="Arquitectura Objetivo y Plan de Migración Cloud",
        version_tag="v1.0",
    )

    # ------------------------------------------------------------------
    # Pagina 1: Portada minimalista ejecutiva
    # ------------------------------------------------------------------
    doc.add_cover_page(
        category="Informe Técnico de Arquitectura y Transformación",
        title="Arquitectura Objetivo y Plan de Migración a Entorno Cloud y Observabilidad",
        subtitle=(
            "Evaluación de la infraestructura actual, diseño de plataforma resiliente Multi-AZ, "
            "estrategia de transición controlada sin pérdida de datos y modelo financiero FinOps"
        ),
        metadata=[
            ("Autor / Equipo", "Equipo de Arquitectura Cloud e Ingeniería SRE"),
            ("Destinatario", "Dirección de Tecnología (CTO) y Comité de Operaciones"),
            ("Código de documento", "ARC-CLD-2026-014"),
            ("Fecha de emisión", "18 de diciembre de 2026"),
            ("Versión y estado", "1.0 - Aprobado para ejecución de Fase 1"),
            ("Clasificación", "Uso interno - Confidencial técnico"),
        ],
    )

    # ------------------------------------------------------------------
    # Pagina 2: Ficha tecnica y control de versiones
    # ------------------------------------------------------------------
    doc.add_document_control(
        tech_sheet=[
            ("Título completo", "Arquitectura Objetivo y Plan de Migración a Entorno Cloud y Observabilidad"),
            ("Identificador", "ARC-CLD-2026-014"),
            ("Responsable técnico", "Dirección de Ingeniería de Plataformas"),
            ("Alcance del sistema", "Plataforma transaccional B2B, portal de clientes, APIs core y analítica operativa"),
            ("Horizonte temporal", "9 meses (enero 2027 - septiembre 2027) divididos en 4 fases"),
            ("Revisores", "Arquitectura de Seguridad, Operaciones TI y Control Financiero (FinOps)"),
        ],
        version_history=[
            ["0.1", "20/11/2026", "Arquitectura Cloud", "Borrador inicial con diagnóstico de CPD y catálogo de cargas."],
            ["0.5", "04/12/2026", "Ingeniería SRE y Seguridad", "Incorporación de requisitos Zero-Trust, RTO/RPO y plano OpenTelemetry."],
            ["0.9", "12/12/2026", "Control Financiero (FinOps)", "Validación de modelo TCO a 3 años y presupuestos por fase."],
            ["1.0", "18/12/2026", "Comité Técnico", "Versión definitiva aprobada para inicio de la fase fundacional."],
        ],
        dedicated_page=True,
    )

    # ------------------------------------------------------------------
    # Pagina 3: Indice automatico de contenidos
    # ------------------------------------------------------------------
    doc.add_toc("Índice de contenidos")

    # ------------------------------------------------------------------
    # Resumen ejecutivo (sin numeracion, incluido en indice)
    # ------------------------------------------------------------------
    doc.add_heading("Resumen ejecutivo", level=1, numbered=False)
    doc.add_paragraph(
        "La infraestructura actual de la organización, alojada en un centro de procesamiento de datos (CPD) "
        "físico de emplazamiento único, presenta restricciones estructurales que limitan el crecimiento del negocio. "
        "Durante los últimos doce meses, los picos de demanda comercial han superado el 84% de la capacidad de "
        "cómputo disponible, mientras que los tiempos medios de aprovisionamiento de nuevos entornos superan "
        "las tres semanas debido a dependencias manuales de hardware y red."
    )
    doc.add_paragraph(
        "Este informe define una arquitectura objetivo nativa en la nube distribuida en múltiples zonas de "
        "disponibilidad (Multi-AZ) junto con un plan de migración progresivo en cuatro fases. El diseño prioriza "
        "la continuidad operativa, el aislamiento de seguridad por capas y la incorporación desde el primer día "
        "de un plano unificado de observabilidad basado en OpenTelemetry."
    )
    doc.add_callout(
        title="RESUMEN CLAVE - IMPACTO PROYECTADO",
        variant="clave",
        body=(
            "La transición completa permite reducir el coste operativo anualizado (TCO) en un 40,1% a partir del "
            "segundo año (de 454k EUR a 272k EUR anuales), elevar la disponibilidad comprometida del 99,35% al "
            "99,95% y disminuir el tiempo medio de recuperación ante incidentes graves (MTTR) de 145 minutos a "
            "menos de 20 minutos."
        ),
    )
    doc.add_paragraph(
        "Para mitigar riesgos operativos y evitar cortes prolongados del servicio, se descarta una migración "
        "masiva en ventana única. En su lugar, se establece una transición por oleadas con replicación continua "
        "de bases de datos y despliegues progresivos tipo Canary, respaldados por criterios objetivos de "
        "validación y retorno rápido en cada hito."
    )

    # ------------------------------------------------------------------
    # Seccion 1: Diagnostico de la situacion actual y objetivos
    # ------------------------------------------------------------------
    doc.add_heading("Diagnóstico de la situación actual y objetivos", level=1)
    doc.add_paragraph(
        "El inventario técnico realizado sobre el CPD principal identifica 38 servidores virtuales distribuidos "
        "en seis hipervisores físicos con una antigüedad media de 5,4 años. La renovación de contratos de "
        "soporte de hardware prevista para el tercer trimestre de 2027 supondría una inversión de capital "
        "(CAPEX) superior a 310.000 EUR sin resolver los cuellos de botella de escalabilidad ni la ausencia de "
        "un emplazamiento secundario activo."
    )

    doc.add_heading("Limitaciones operativas identificadas", level=2)
    doc.add_paragraph(
        "El análisis de incidentes registrados en los últimos cuatro trimestres muestra que el 68% de las "
        "degradaciones de servicio derivan de cuatro carencias técnicas concretas que deben corregirse en la "
        "nueva plataforma:"
    )
    doc.add_bullet_list([
        (
            "Punto único de fallo en red y persistencia",
            "La base de datos relacional principal opera en modo activo-pasivo dentro del mismo rack físico, "
            "lo que expone a todo el sistema a caídas eléctricas o fallos de cabina de almacenamiento.",
        ),
        (
            "Escalado vertical lento y costoso",
            "Los picos estacionales de facturación y cierre mensual obligan a sobredimensionar la capacidad "
            "durante todo el año para absorber menos de 40 horas mensuales de carga máxima.",
        ),
        (
            "Visibilidad fragmentada ante incidentes",
            "Los registros de aplicación, las métricas de sistema operativo y las trazas de red residen en "
            "herramientas inconexas, dificultando la correlación de causa raíz y alargando el MTTR.",
        ),
        (
            "Despliegues manuales y deriva de configuración",
            "Las diferencias acumuladas entre los entornos de preproducción y producción originan fallos "
            "recurrentes tras las publicaciones quincenales y obligan a programar ventanas nocturnas.",
        ),
    ])

    doc.add_heading("Objetivos cuantitativos de la transformación", level=2)
    doc.add_paragraph(
        "Con el fin de evaluar objetivamente el éxito del proyecto, la Tabla 1 establece la línea base medida "
        "durante el ejercicio 2026 frente a los objetivos comprometidos al finalizar la migración."
    )
    doc.add_table(
        caption="Comparativa de indicadores operativos actuales frente a los objetivos de la plataforma cloud.",
        headers=["Indicador técnico / negocio", "Línea base 2026", "Objetivo 2027", "Mejora esperada"],
        rows=[
            ["Disponibilidad anual del servicio (SLA)", "99,35%", "99,95%", "+0,60 pp"],
            ["Tiempo de recuperación objetivo (RTO)", "240 min", "15 min", "-93,8%"],
            ["Punto de recuperación objetivo (RPO)", "60 min", "1 min", "-98,3%"],
            ["Latencia p95 en API transaccional", "420 ms", "120 ms", "-71,4%"],
            ["Tiempo medio de reparación (MTTR)", "145 min", "18 min", "-87,6%"],
            ["Frecuencia de despliegue en producción", "2 / mes", "20 / mes", "10x"],
            ["Coste anual total de infraestructura (TCO)", "454.000 EUR", "272.000 EUR", "-40,1%"],
        ],
        col_widths=[6.8, 3.1, 3.1, 3.0],
        col_alignments=["left", "right", "right", "right"],
    )

    # ------------------------------------------------------------------
    # Seccion 2: Arquitectura objetivo de la plataforma cloud
    # ------------------------------------------------------------------
    doc.add_heading("Arquitectura objetivo de la plataforma cloud", level=1)
    doc.add_paragraph(
        "La arquitectura diseñada sigue el principio de separación estricta de responsabilidades entre el plano "
        "de acceso perimetral, la capa de cómputo elástico, la persistencia gestionada y el plano transversal "
        "de observabilidad. Todos los componentes críticos se despliegan en tres zonas de disponibilidad dentro "
        "de una misma región europea para cumplir con los requisitos de residencia de datos del RGPD."
    )
    doc.add_figure(
        image_path=figs["arch"],
        caption="Diagrama de arquitectura objetivo Multi-AZ con seguridad perimetral y plano unificado de observabilidad.",
        width_cm=15.4,
    )

    doc.add_heading("Diseño de red, cómputo y persistencia", level=2)
    doc.add_paragraph(
        "Como se ilustra en la Figura 1, el tráfico entrante se termina en un borde geodistribuido protegido "
        "mediante cortafuegos de aplicaciones web (WAF) y mitigación automática de ataques DDoS. Ninguna carga "
        "de cómputo ni instancia de base de datos dispone de dirección IP pública; todo acceso administrativo "
        "se canaliza mediante sesiones auditadas con credenciales efímeras."
    )

    doc.add_heading("Cómputo contenerizado y autoescalado", level=3)
    doc.add_paragraph(
        "Los servicios de negocio se empaquetan como contenedores inmutables gestionados sobre un clúster "
        "Kubernetes administrado. El autoescalado horizontal de pods (HPA) responde a métricas de latencia y "
        "profundidad de colas, mientras que el aprovisionador de nodos añade o retira capacidad en menos de "
        "noventa segundos para ajustar el consumo real a la curva de tráfico diario."
    )

    doc.add_heading("Persistencia gestionada y resiliencia de datos", level=3)
    doc.add_paragraph(
        "La base de datos transaccional migra a un servicio PostgreSQL gestionado con replicación síncrona "
        "Multi-AZ y conmutación automática en menos de sesenta segundos. Además, se habilita la recuperación "
        "a un punto en el tiempo (PITR) con retención de 35 días y copias cifradas en una región secundaria "
        "para garantizar la supervivencia ante desastres regionales."
    )

    doc.add_callout(
        title="NOTA DE ARQUITECTURA",
        variant="nota",
        body=(
            "La adopción de servicios gestionados para Kubernetes, PostgreSQL y caché Redis reduce en un 62% "
            "las horas dedicadas a parcheo de sistema operativo, gestión de clústeres y mantenimiento de copias "
            "de seguridad, liberando al equipo SRE para tareas de fiabilidad y automatización."
        ),
    )

    doc.add_heading("Seguridad Zero-Trust y automatización de infraestructura", level=2)
    doc.add_paragraph(
        "Toda la infraestructura se define como código (IaC) mediante módulos versionados de Terraform revisados "
        "por pares antes de su aplicación. El tráfico interno entre microservicios emplea cifrado mutuo (mTLS) "
        "y políticas de red restrictivas por defecto, de modo que cada servicio únicamente puede comunicarse con "
        "las dependencias declaradas explícitamente en su manifiesto."
    )
    doc.add_code_block(
        title="Extracto de referencia - Política declarativa de red y cuotas (Kubernetes NetworkPolicy)",
        code=(
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            "  name: allow-api-to-postgres-only\n"
            "  namespace: core-production\n"
            "spec:\n"
            "  podSelector:\n"
            "    matchLabels:\n"
            "      app: billing-api\n"
            "  policyTypes: [Egress]\n"
            "  egress:\n"
            "    - to:\n"
            "        - ipBlock:\n"
            "            cidr: 10.24.40.0/24\n"
            "      ports:\n"
            "        - protocol: TCP\n"
            "          port: 5432"
        ),
    )

    # ------------------------------------------------------------------
    # Seccion 3: Plano de observabilidad y gobierno operativo
    # ------------------------------------------------------------------
    doc.add_heading("Plano de observabilidad y gobierno operativo", level=1)
    doc.add_paragraph(
        "Migrar cargas de trabajo sin rediseñar la observabilidad traslada los problemas operativos existentes "
        "a un entorno distribuido más difícil de diagnosticar. Por esta razón, la instrumentación mediante "
        "OpenTelemetry constituye un requisito obligatorio de entrada a producción para todos los servicios "
        "migrados."
    )

    doc.add_heading("Pilares de telemetría y objetivos de nivel de servicio (SLO)", level=2)
    doc.add_paragraph(
        "Cada servicio expone métricas estandarizadas bajo el método RED (tasa de peticiones, tasa de errores "
        "y duración), trazas distribuidas con propagación de contexto W3C y registros estructurados en JSON "
        "correlacionados por identificador de traza. La Tabla 2 detalla los umbrales de alerta vinculados al "
        "presupuesto de error."
    )
    doc.add_table(
        caption="Matriz de objetivos de nivel de servicio (SLO) y políticas de alertado operativo.",
        headers=["Dominio funcional", "Indicador SLI", "Objetivo SLO", "Presupuesto error (30 d)", "Severidad alerta"],
        rows=[
            ["API de autenticación", "Peticiones HTTP 2xx/3xx", "99,98%", "8,6 min", "P1 - Guardia 24x7"],
            ["API transaccional core", "Latencia p95 < 150 ms", "99,90%", "43,2 min", "P1 - Guardia 24x7"],
            ["Motor de facturación", "Lotes completados en SLA", "99,80%", "86,4 min", "P2 - Horario extendido"],
            ["Portal web de clientes", "Disponibilidad sintética", "99,95%", "21,6 min", "P1 - Guardia 24x7"],
            ["Analítica operativa", "Frescura datos < 15 min", "99,50%", "216,0 min", "P3 - Horario laboral"],
        ],
        col_widths=[3.6, 3.6, 2.2, 3.2, 3.4],
        col_alignments=["left", "left", "right", "right", "left"],
    )

    doc.add_callout(
        title="IMPORTANTE - GOBIERNO DE PRESUPUESTOS DE ERROR",
        variant="importante",
        body=(
            "Cuando un servicio consuma más del 75% de su presupuesto de error mensual en una ventana móvil de "
            "30 días, se congelan automáticamente los despliegues de nuevas funcionalidades y el equipo prioriza "
            "exclusivamente tareas de estabilidad hasta recuperar el margen operativo."
        ),
    )

    # ------------------------------------------------------------------
    # Seccion 4: Plan de migracion por fases y gestion de riesgos
    # ------------------------------------------------------------------
    doc.add_heading("Plan de migración por fases y gestión de riesgos", level=1)
    doc.add_paragraph(
        "El despliegue se estructura en cuatro fases secuenciales a lo largo de nueve meses. Cada fase concluye "
        "con una revisión formal de salida (Go/No-Go) basada en pruebas de carga, auditoría de seguridad y "
        "validación de los costes reales frente al presupuesto previsto."
    )

    doc.add_heading("Hoja de ruta de ejecución", level=2)
    doc.add_numbered_list([
        (
            "Fase 1 - Landing Zone y cimientos (meses 1-2)",
            "Construcción de la red privada virtual Multi-AZ, federación de identidades, políticas de seguridad "
            "preventivas, pipelines CI/CD con Terraform y despliegue del plano central de OpenTelemetry.",
        ),
        (
            "Fase 2 - Migración piloto y validación de patrones (meses 3-4)",
            "Traslado de dos servicios no críticos y del portal de documentación mediante patrón Replatform. "
            "Validación de latencias, alertas P1/P2 y procedimientos de respaldo y restauración.",
        ),
        (
            "Fase 3 - Transición de APIs core y base de datos principal (meses 5-7)",
            "Activación de replicación lógica continua (CDC) desde PostgreSQL on-premise hacia el clúster "
            "gestionado, pruebas de rendimiento al 200% de carga pico y corte controlado Canary (5%, 25%, 100%).",
        ),
        (
            "Fase 4 - Optimización FinOps y apagado del CPD (meses 8-9)",
            "Ajuste fino de tamaños de instancia (rightsizing), compra de planes de ahorro a 1 y 3 años, "
            "descomisionado ordenado de servidores físicos y auditoría de cumplimiento final.",
        ),
    ])

    doc.add_figure(
        image_path=figs["perf"],
        caption="Evolución proyectada de la latencia p95 en la API core y del MTTR a lo largo de las cuatro fases.",
        width_cm=15.0,
    )
    doc.add_paragraph(
        "La Figura 2 muestra cómo la combinación de autoescalado elástico, caché distribuida y telemetría "
        "correlacionada reduce progresivamente tanto la latencia percibida por los clientes como el tiempo "
        "necesario para diagnosticar y resolver incidentes operativos."
    )

    doc.add_heading("Matriz de riesgos críticos y planes de mitigación", level=2)
    doc.add_paragraph(
        "La Tabla 3 sintetiza los cinco riesgos de mayor impacto identificados durante la planificación junto "
        "con sus controles preventivos y planes de contingencia operativos."
    )
    doc.add_table(
        caption="Matriz de riesgos prioritarios de la migración y medidas de mitigación asignadas.",
        headers=["Riesgo identificado", "Impacto", "Prob.", "Control preventivo y plan de mitigación"],
        rows=[
            [
                "Pérdida o desincronización de datos durante el corte",
                "Crítico",
                "Baja",
                "Replicación CDC con validación de sumas de control y ventana de congelación de escritura inferior a 3 minutos.",
            ],
            [
                "Incremento inesperado de gasto cloud en fase inicial",
                "Alto",
                "Media",
                "Etiquetado obligatorio por servicio, presupuestos automáticos con alertas al 70% y políticas de apagado nocturno en no producción.",
            ],
            [
                "Latencia en integraciones con sistemas legados",
                "Alto",
                "Media",
                "Enlace privado dedicado redundante (< 6 ms) y caché local para consultas de catálogo de alta lectura.",
            ],
            [
                "Curva de aprendizaje del equipo en Kubernetes y Terraform",
                "Medio",
                "Alta",
                "Programa de formación práctica en meses 1-2, módulos IaC estandarizados y acompañamiento SRE durante el piloto.",
            ],
            [
                "Incumplimiento de controles de seguridad en despliegues",
                "Crítico",
                "Baja",
                "Escaneo automático de imágenes y plantillas IaC en CI/CD con bloqueo obligatorio ante vulnerabilidades críticas.",
            ],
        ],
        col_widths=[3.6, 1.8, 1.6, 9.0],
        col_alignments=["left", "left", "left", "left"],
    )

    doc.add_callout(
        title="ADVERTENCIA - CRITERIO DE REVERSIÓN INMEDIATA",
        variant="advertencia",
        body=(
            "Durante el corte de la Fase 3, si la tasa de error 5xx supera el 0,5% durante más de cinco minutos "
            "consecutivos o la latencia p95 excede 300 ms, el director de cambio ejecutará la reversión inmediata "
            "de tráfico hacia el CPD mediante cambio de pesos DNS sin esperar diagnóstico extendido."
        ),
    )

    # ------------------------------------------------------------------
    # Seccion 5: Analisis financiero y modelo FinOps
    # ------------------------------------------------------------------
    doc.add_heading("Análisis financiero y modelo FinOps", level=1)
    doc.add_paragraph(
        "La viabilidad económica del proyecto se evalúa comparando el coste total de propiedad (TCO) de mantener "
        "y renovar el CPD actual frente al coste operativo proyectado en nube pública, incorporando descuentos "
        "por compromiso de uso sostenido y costes temporales de doble ejecución durante la transición."
    )
    doc.add_figure(
        image_path=figs["tco"],
        caption="Comparativa de coste anual por partida presupuestaria entre entorno on-premise actual y arquitectura cloud.",
        width_cm=15.0,
    )
    doc.add_paragraph(
        "Tal como refleja la Figura 3, el mayor ahorro procede de la consolidación del cómputo elástico, la "
        "eliminación de licencias sobredimensionadas de base de datos y la automatización de tareas operativas "
        "repetitivas. La inversión puntual de migración (168.000 EUR entre servicios especializados, formación y "
        "operación en paralelo) alcanza el punto de equilibrio en el mes 14 tras el inicio del proyecto."
    )

    doc.add_heading("Controles de gobierno económico continuo", level=2)
    doc.add_bullet_list([
        (
            "Etiquetado obligatorio de recursos",
            "Ningún recurso puede desplegarse sin etiquetas de centro de coste, servicio, entorno y propietario "
            "técnico, lo que permite imputar el 100% de la factura mensual a cada línea de negocio.",
        ),
        (
            "Revisión mensual de eficiencia (FinOps)",
            "El equipo de plataforma evalúa mensualmente el grado de utilización de CPU, memoria y almacenamiento "
            "para ejecutar ajustes de capacidad y eliminar volúmenes huérfanos.",
        ),
        (
            "Compromisos escalonados de ahorro",
            "Tras estabilizar el consumo real durante 60 días en producción, se contratan planes de ahorro para "
            "el 65% de la carga base, manteniendo el 35% restante en modalidad bajo demanda para picos.",
        ),
    ])

    # ------------------------------------------------------------------
    # Seccion 6: Conclusiones y proximos pasos
    # ------------------------------------------------------------------
    doc.add_heading("Conclusiones y próximos pasos", level=1)
    doc.add_paragraph(
        "La migración hacia una arquitectura cloud Multi-AZ gobernada mediante infraestructura como código y "
        "observabilidad nativa elimina los riesgos críticos de obsolescencia del CPD actual, mejora de forma "
        "medible la resiliencia del servicio y genera un ahorro recurrente superior a 180.000 EUR anuales una "
        "vez completada la transición."
    )
    doc.add_paragraph(
        "Para mantener la fecha objetivo de cierre en septiembre de 2027, se solicitan las siguientes decisiones "
        "inmediatas al Comité de Tecnología durante las próximas dos semanas:"
    )
    doc.add_numbered_list([
        (
            "Aprobación presupuestaria de la Fase 1",
            "Liberar la partida inicial de 48.000 EUR correspondiente a la construcción de la Landing Zone, "
            "enlace privado redundante y programa de capacitación del equipo interno.",
        ),
        (
            "Designación formal del equipo núcleo",
            "Asignar dedicación mínima del 70% a dos ingenieros de plataforma, un especialista de seguridad "
            "y un arquitecto de datos durante los próximos seis meses.",
        ),
        (
            "Congelación de compras de hardware físico",
            "Suspender la renovación de servidores del CPD actual y mantener únicamente el soporte extendido "
            "mensual estrictamente necesario hasta completar el apagado de la Fase 4.",
        ),
    ])

    # ------------------------------------------------------------------
    # Glosario y Referencias
    # ------------------------------------------------------------------
    doc.add_heading("Glosario y referencias", level=1, numbered=False)
    doc.add_glossary_table(
        terms=[
            ("CDC (Change Data Capture)", "Técnica de replicación continua que captura cambios a nivel de registro en una base de datos origen y los aplica con mínima latencia en destino."),
            ("FinOps", "Disciplina operativa y financiera que aporta visibilidad, control y optimización continua al gasto en infraestructura cloud."),
            ("IaC (Infrastructure as Code)", "Práctica de aprovisionar y gestionar recursos de infraestructura mediante archivos declarativos versionados."),
            ("MTTR", "Tiempo medio necesario para diagnosticar y restaurar completamente un servicio tras un incidente."),
            ("Multi-AZ", "Despliegue redundante distribuido en múltiples centros de datos físicamente aislados dentro de una misma región geográfica."),
            ("PITR", "Recuperación a un punto en el tiempo exacto mediante combinación de copias base y registros de transacciones."),
            ("RPO / RTO", "Pérdida máxima admisible de datos expresada en tiempo (RPO) y tiempo máximo admisible de interrupción del servicio (RTO)."),
            ("SLO / SLI", "Objetivo cuantitativo de fiabilidad comprometido (SLO) medido a través de un indicador técnico observable (SLI)."),
        ],
    )

    doc.add_heading("Referencias técnicas", level=2, numbered=False)
    doc.add_references([
        "Beyer, B., Jones, C., Petoff, J., y Murphy, N. R. (2016). Site Reliability Engineering: How Google Runs Production Systems. O'Reilly Media.",
        "Cloud Native Computing Foundation (CNCF). (2025). OpenTelemetry Specification v1.38 - Traces, Metrics and Logs Data Model.",
        "FinOps Foundation. (2025). FinOps Framework: Cloud Financial Management Principles and Capabilities.",
        "National Institute of Standards and Technology (NIST). (2020). Zero Trust Architecture (Special Publication 800-207).",
        "ISO/IEC 27001:2022. Information security, cybersecurity and privacy protection - Information security management systems.",
    ])

    saved = doc.save(str(output_docx))
    return Path(saved)


if __name__ == "__main__":
    out = SKILL_ROOT / "examples" / "Informe_Arquitectura_Migracion_Cloud.docx"
    result = build_report(out)
    print(f"Documento generado correctamente: {result}")
