<?php
/**
 * Aprendiz: Andres Capera
 * Programa: Tecnologo en Analisis y Desarrollo de Software (ADSO) - SENA
 * Actividad: Taller Tecnico Integrado - Backend PHP Nativo con Firebase JWT
 */

// Cargamos el autoloader de Composer para usar la libreria firebase/php-jwt
require_once __DIR__ . '/vendor/autoload.php';

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

// Definimos que todas las respuestas de esta API seran en formato JSON estandar
header('Content-Type: application/json; charset=utf-8');

const SECRET_KEY = 'clave_secreta_adso_sena_2026';
const DATA_FILE = __DIR__ . '/data.json';

// =========================================================================
// FUNCIONES AUXILIARES (Respuestas HTTP y Persistencia JSON)
// =========================================================================

// Funcion estandarizada para devolver el codigo de estado HTTP y terminar la ejecucion
function enviarRespuesta(int $codigoHttp, array $datos): void {
    http_response_code($codigoHttp);
    echo json_encode($datos, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

function leerTareas(): array {
    if (!file_exists(DATA_FILE)) {
        file_put_contents(DATA_FILE, '[]');
    }
    $contenido = file_get_contents(DATA_FILE);
    return json_decode($contenido, true) ?? [];
}

function guardarTareas(array $tareas): void {
    file_put_contents(DATA_FILE, json_encode($tareas, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
}

// =========================================================================
// VALIDACION DE TOKEN BEARER (Modulo 02: Seguridad JWT en PHP)
// =========================================================================

function validarTokenJWT(): object {
    // Obtenemos las cabeceras HTTP de la peticion entrante
    $headers = function_exists('apache_request_headers') ? apache_request_headers() : [];
    $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? $_SERVER['HTTP_AUTHORIZATION'] ?? '';

    // Extraemos el token que viene despues de la palabra "Bearer "
    if (!preg_match('/Bearer\s(\S+)/', $authHeader, $matches)) {
        enviarRespuesta(401, [
            'estado' => 'error',
            'mensaje' => 'Token no proporcionado o formato Bearer incorrecto.'
        ]);
    }

    $jwt = $matches[1];

    try {
        // Decodificamos y verificamos firma HMACSHA256 y tiempo de expiracion (exp)
        $decoded = JWT::decode($jwt, new Key(SECRET_KEY, 'HS256'));
        return $decoded;
    } catch (Exception $e) {
        // Si alteraron el token o ya vencio, lanzara excepcion y devolvemos 401
        enviarRespuesta(401, [
            'estado' => 'error',
            'mensaje' => 'Token invalido o expirado: ' . $e->getMessage()
        ]);
    }
}

// =========================================================================
// ENRUTADOR NATIVO (Captura de Metodo HTTP y URI)
// =========================================================================

$metodo = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

// Leemos el cuerpo JSON enviado en peticiones POST o PUT
$inputJSON = file_get_contents('php://input');
$body = json_decode($inputJSON, true) ?? [];

// -------------------------------------------------------------------------
// RUTA 1: POST /api/login (Publica - Genera el Token)
// -------------------------------------------------------------------------
if ($uri === '/api/login' && $metodo === 'POST') {
    $usuario = $body['usuario'] ?? '';
    $password = $body['password'] ?? '';

    if (empty($usuario) || empty($password)) {
        enviarRespuesta(400, [
            'estado' => 'error',
            'mensaje' => 'Faltan parametros obligatorios (usuario y password).'
        ]);
    }

    if ($usuario === 'aprendiz' && $password === 'sena123') {
        $tiempoActual = time(); // Timestamp UNIX (iat)
        $payload = [
            'iat' => $tiempoActual,              // Issued At: cuando se creo
            'exp' => $tiempoActual + 3600,       // Expiration: vence en 1 hora (3600 seg)
            'sub' => 101,
            'data' => [
                'usuario' => 'aprendiz',
                'rol' => 'desarrollador_adso'
            ]
        ];

        $token = JWT::encode($payload, SECRET_KEY, 'HS256');

        enviarRespuesta(200, [
            'estado' => 'ok',
            'mensaje' => 'Login exitoso en PHP',
            'token' => $token
        ]);
    }

    enviarRespuesta(401, [
        'estado' => 'error',
        'mensaje' => 'Credenciales invalidas.'
    ]);
}

// -------------------------------------------------------------------------
// RUTAS PROTEGIDAS: /api/tareas y /api/tareas/{id}
// -------------------------------------------------------------------------

// Si la ruta empieza por /api/tareas, exigimos obligatoriamente un JWT valido
if (strpos($uri, '/api/tareas') === 0) {
    $usuarioToken = validarTokenJWT(); // Ejecuta el filtro de seguridad
    $tareas = leerTareas();

    // Verificamos si viene un ID en la URL (ej. /api/tareas/2)
    $tieneId = preg_match('#^/api/tareas/(\d+)$#', $uri, $matchesId);
    $idBuscado = $tieneId ? (int)$matchesId[1] : null;

    // 1. GET /api/tareas -> Listar todas
    if ($uri === '/api/tareas' && $metodo === 'GET') {
        enviarRespuesta(200, [
            'estado' => 'ok',
            'usuario' => $usuarioToken->data->usuario,
            'data' => $tareas
        ]);
    }

    // 2. POST /api/tareas -> Crear nueva tarea
    if ($uri === '/api/tareas' && $metodo === 'POST') {
        $titulo = trim($body['titulo'] ?? '');

        if ($titulo === '') {
            enviarRespuesta(400, [
                'estado' => 'error',
                'mensaje' => 'El campo "titulo" es obligatorio.'
            ]);
        }

        $ultimoId = count($tareas) > 0 ? end($tareas)['id'] : 0;
        $nuevaTarea = [
            'id' => $ultimoId + 1,
            'titulo' => $titulo,
            'completada' => isset($body['completada']) ? (bool)$body['completada'] : false
        ];

        $tareas[] = $nuevaTarea;
        guardarTareas($tareas);

        enviarRespuesta(201, [
            'estado' => 'ok',
            'mensaje' => 'Tarea creada exitosamente',
            'data' => $nuevaTarea
        ]);
    }

    // 3. PUT /api/tareas/{id} -> Actualizar tarea existente
    if ($tieneId && $metodo === 'PUT') {
        if (!isset($body['titulo']) || !isset($body['completada']) || !is_bool($body['completada'])) {
            enviarRespuesta(400, [
                'estado' => 'error',
                'mensaje' => 'Se requiere "titulo" y "completada" (booleano).'
            ]);
        }

        $encontrado = false;
        $tareaActualizada = null;

        foreach ($tareas as &$tarea) {
            if ($tarea['id'] === $idBuscado) {
                $tarea['titulo'] = trim($body['titulo']);
                $tarea['completada'] = $body['completada'];
                $tareaActualizada = $tarea;
                $encontrado = true;
                break;
            }
        }

        if (!$encontrado) {
            enviarRespuesta(404, [
                'estado' => 'error',
                'mensaje' => "Tarea con ID $idBuscado no encontrada."
            ]);
        }

        guardarTareas($tareas);
        enviarRespuesta(200, [
            'estado' => 'ok',
            'mensaje' => 'Tarea actualizada',
            'data' => $tareaActualizada
        ]);
    }

    // 4. DELETE /api/tareas/{id} -> Eliminar tarea
    if ($tieneId && $metodo === 'DELETE') {
        $indiceEncontrado = null;
        foreach ($tareas as $indice => $tarea) {
            if ($tarea['id'] === $idBuscado) {
                $indiceEncontrado = $indice;
                break;
            }
        }

        if ($indiceEncontrado === null) {
            enviarRespuesta(404, [
                'estado' => 'error',
                'mensaje' => "No se encontro el ID $idBuscado para eliminar."
            ]);
        }

        $eliminada = array_splice($tareas, $indiceEncontrado, 1)[0];
        guardarTareas($tareas);

        enviarRespuesta(200, [
            'estado' => 'ok',
            'mensaje' => 'Tarea eliminada',
            'data' => $eliminada
        ]);
    }
}

// Si piden cualquier otra ruta inexistente
enviarRespuesta(404, [
    'estado' => 'error',
    'mensaje' => 'Endpoint no encontrado en la API.'
]);
