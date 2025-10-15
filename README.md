# 🧠 Proyecto Django + Ollama + PostgreSQL (con soporte GPU)

Este proyecto implementa una aplicación **Django** que analiza correos electrónicos y realiza inferencias con modelos de lenguaje locales ejecutados en **Ollama**.  
Todo el entorno se ejecuta mediante **Docker Compose**, integrando servicios de backend, base de datos y modelos IA.

---

## 🧩 Arquitectura general

El entorno está compuesto por tres servicios principales:

| Servicio | Descripción | Imagen / Build |
|-----------|--------------|----------------|
| **ollama** | Motor LLM local con soporte para GPU NVIDIA | `ollama/ollama:0.11.4` |
| **web** | Aplicación Django + LangChain (analiza EML, consulta APIs y muestra resultados) | `Dockerfile` local |
| **db** | Base de datos PostgreSQL 15 persistente | `postgres:15` |

Los contenedores se orquestan con Docker Compose (versión 3.9).


## 📁 Estructura del proyecto
```bash
phishing_project
├── Dockerfile
├── docker-compose.yml
├── README.md
├── requirements.txt
├── manage.py
├── phishing_django/
│   ├── settings.py
│   ├── urls.py
│   ├── wsgi.py
│   └── asgi.py
├── analyzer/
│   ├── admin.py
│   ├── models.py
│   ├── views.py
│   ├── urls.py
│   ├── templates/analyzer/
│   │   ├── upload.html
│   │   └── result.html
│   ├── static/analyzer/
│   │   └── ia_loading.gif
│   └── utils/
│       ├── abuseip_client.py
│       ├── eml_parser.py
│       ├── exclusions.py
│       ├── langchain_llm.py
│       ├── url_tools.py
│       └── vt_client.py
├── media/
└── postgres_data/
```
---

## ⚙️ docker-compose.yml

```yaml
version: "3.9"

services:
  ollama:
    image: ollama/ollama:0.11.4
    container_name: ollama
    ports:
      - "11434:11434"
    volumes:
      - ollama-data:/root/.ollama
    restart: unless-stopped
    deploy:
      resources:
        reservations:
          devices:
            - capabilities: [gpu]
    runtime: nvidia

  web:
    build: .
    container_name: django-app
    ports:
      - "80:8000"
    restart: always
    volumes:
      - .:/app
      - /var/run/docker.sock:/var/run/docker.sock
    env_file:
      - .env
    environment:
      - OLLAMA_HOST=$OLLAMA_HOST
      - POSTGRES_DB=$POSTGRES_DB
      - POSTGRES_USER=$POSTGRES_USER
      - POSTGRES_PASSWORD=$POSTGRES_PASSWORD
      - POSTGRES_HOST=$POSTGRES_HOST
      # Email SMTP
      - EMAIL_HOST=$EMAIL_HOST
      - EMAIL_PORT=$EMAIL_PORT
      - EMAIL_USE_TLS=$EMAIL_USE_TLS
      - EMAIL_HOST_USER=$EMAIL_HOST_USER
      - EMAIL_HOST_PASSWORD=$EMAIL_HOST_PASSWORD
    depends_on:
      - ollama
      - db
    command: >
      sh -c "python manage.py migrate &&
             python manage.py runserver 0.0.0.0:8000"

  db:
    image: postgres:15
    container_name: phishing_postgres
    restart: always
    ports:
      - "5432:5432"
    environment:
      POSTGRES_DB: $POSTGRES_DB
      POSTGRES_USER: $POSTGRES_USER
      POSTGRES_PASSWORD: $POSTGRES_PASSWORD
    volumes:
      - ./postgres_data:/var/lib/postgresql/data

volumes:
  ollama-data:
```
## 🐳 Dockerfile
```yaml
    FROM python:3.11-slim 

    WORKDIR /app

    COPY requirements.txt .
    RUN pip install --no-cache-dir -r requirements.txt
    RUN apt-get update && apt-get install -y docker.io

    COPY . .

    CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
```
Este archivo genera la imagen del servicio web, instala las dependencias de Python y Django, y deja disponible el servidor de desarrollo.

## 🧠 Inicializar un Proyecto Django

1. Crear entorno virtual (solo si trabajas fuera de Docker)
```bash
py -3.11 -m venv .venv
.venv\Scripts\activate  # Windows
source .venv/bin/activate  # Linux/macOS
```

2. Instalar dependencias
```bash
pip install -r requirements.txt
```

## 🚀 Levantar el entorno
```bash
docker-compose build
docker-compose up -d
```
## ⚙️ Validaciones útiles

### 🚀 Listar modelos cargados
```docker exec -it ollama ollama list```

### Verificar GPU activa en contenedor Ollama
```docker exec -it ollama nvidia-smi```

### 🚀 Reiniciar el contenedor de Ollama por si se cuelga
docker exec -it ollama ollama ps
docker exec -it ollama ollama stop all


## 🧠 Como cargar modelos con Ollama en docker
Ejecuta cualquiera de los siguientes comandos:
```bash
docker exec -it ollama ollama pull llama3
docker exec -it ollama ollama pull gpt-oss:20b
docker exec -it ollama ollama pull deepseek-r1:8b
docker exec -it ollama ollama pull deepseek-r1:14b
docker exec -it ollama ollama pull qwen3:8b
docker exec -it ollama ollama pull qwen3:14b
docker exec -it ollama ollama pull qwen3:4b-instruct
docker exec -it ollama ollama pull qwen3:4b-thinking-2507-fp16
```

## 🧾 Notas finales

- Todos los servicios reinician automáticamente si el servidor se apaga.
- La carpeta ollama-data guarda los modelos descargados, evitando tener que bajarlos nuevamente.

## 🧑‍💻 Comandos rápidos

| Tarea                        | Comando                                                    |
| ---------------------------- | ---------------------------------------------------------- |
| Reconstruir entorno          | `docker-compose build`                                     |
| Levantar entorno             | `docker-compose up -d`                                     |
| Ver logs                     | `docker-compose logs -f`                                   |
| Acceder al contenedor Django | `docker exec -it django-app bash`                          |
| Aplicar migraciones          | `docker-compose exec web python manage.py migrate`         |
| Crear superusuario           | `docker-compose exec web python manage.py createsuperuser` |



***Autor:*** Darwin Muñoz
***Licencia:*** MIT
***Versión:*** 1.0
***Compatibilidad:*** Docker + NVIDIA GPU + Django 5 + Ollama 0.11.x