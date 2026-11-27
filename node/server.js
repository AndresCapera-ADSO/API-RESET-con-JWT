/**
 * Aprendiz: Andres Capera
 * Programa: Tecnologo en Analisis y Desarrollo de Software (ADSO) - SENA
 * Actividad: Taller Tecnico Integrado - JWT, APIs REST y Codigos de Estado
 */

const express = require('express');
const jwt = require('jsonwebtoken');
const fs = require('fs'); // Modulo nativo para leer y escribir archivos locales (data.json)
const path = require('path');

const app = express();
const PORT = 3000;

// NOTA DE APRENDIZ: Esta clave secreta firma el token. En produccion iria en un archivo .env
const SECRET_KEY = 'clave_secreta_adso_sena_2026';
const DATA_FILE = path.join(__dirname, 'data.json');

// Middleware para que Express entienda cuerpos de peticion en formato JSON
app.use(express.json());

// =========================================================================
// FUNCIONES AUXILIARES DE PERSISTENCIA (Modulo 03: CRUD sobre JSON)
// =========================================================================

// Lee el archivo data.json y lo convierte de texto a un arreglo de JavaScript
const leerTareas = () => {
    try {
        if (!fs.existsSync(DATA_FILE)) {
            fs.writeFileSync(DATA_FILE, '[]', 'utf8');
        }
        const contenido = fs.readFileSync(DATA_FILE, 'utf8');
        return JSON.parse(contenido);
    } catch (error) {
        return [];
    }
};

// Recibe el arreglo actualizado y sobrescribe el archivo data.json formateado
const guardarTareas = (tareas) => {
    fs.writeFileSync(DATA_FILE, JSON.stringify(tareas, null, 2), 'utf8');
};

// =========================================================================
// MIDDLEWARE DE SEGURIDAD JWT (Modulo 02: Anatomia y Verificacion JWT)
// =========================================================================

const verificarToken = (req, res, next) => {
    // 1. Extraemos la cabecera 'Authorization' (formato esperado: "Bearer <token>")
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    // 2. Si no enviaron token, cortamos el flujo y devolvemos 401 Unauthorized
    if (!token) {
        return res.status(401).json({ 
            estado: 'error',
            mensaje: 'Acceso denegado. Token no proporcionado.' 
        });
    }

    // 3. Verificamos que la firma coincida con SECRET_KEY y que no haya expirado (exp)
    jwt.verify(token, SECRET_KEY, (err, decoded) => {
        if (err) {
            return res.status(401).json({ 
                estado: 'error',
                mensaje: 'Token invalido o expirado.' 
            });
        }
        // Guardamos los datos decodificados (payload) en la peticion para usarlos luego
        req.user = decoded;
        next(); // Damos paso a la ruta protegida
    });
};

// =========================================================================
// RUTA DE AUTENTICACION (Generacion de Token)
// =========================================================================

app.post('/api/login', (req, res) => {
    const { usuario, password } = req.body;

    // Validacion basica de parametros obligatorios (400 Bad Request)
    if (!usuario || !password) {
        return res.status(400).json({
            estado: 'error',
            mensaje: 'Faltan credenciales obligatorias (usuario y password).'
        });
    }

    // Simulacion de validacion de usuario (Regla de oro: nunca guardar password en el payload)
    if (usuario === 'aprendiz' && password === 'sena123') {
        const payload = {
            sub: 101,
            usuario: 'aprendiz',
            rol: 'desarrollador_adso'
        };

        // Firmamos el token con algoritmo HS256 (por defecto) y expiracion de 1 hora
        const token = jwt.sign(payload, SECRET_KEY, { expiresIn: '1h' });

        return res.status(200).json({
            estado: 'ok',
            mensaje: 'Autenticacion exitosa',
            token: token
        });
    }

    return res.status(401).json({
        estado: 'error',
        mensaje: 'Credenciales incorrectas.'
    });
});

// =========================================================================
// ENDPOINTS CRUD PROTEGIDOS (Modulo 01 y 03: Metodos HTTP y Codigos de Estado)
// =========================================================================

// 1. GET /api/tareas -> Lectura de recursos (200 OK)
app.get('/api/tareas', verificarToken, (req, res) => {
    const tareas = leerTareas();
    res.status(200).json({
        estado: 'ok',
        usuario_autenticado: req.user.usuario,
        data: tareas
    });
});

// 2. POST /api/tareas -> Creacion de recurso (201 Created / 400 Bad Request)
app.post('/api/tareas', verificarToken, (req, res) => {
    const { titulo, completada } = req.body;

    // Validamos que venga el campo obligatorio 'titulo'
    if (!titulo || titulo.trim() === '') {
        return res.status(400).json({
            estado: 'error',
            mensaje: 'El campo "titulo" es obligatorio en el cuerpo de la peticion.'
        });
    }

    const tareas = leerTareas();
    // Autoincremento de ID basado en el ultimo registro existente
    const nuevoId = tareas.length > 0 ? tareas[tareas.length - 1].id + 1 : 1;

    const nuevaTarea = {
        id: nuevoId,
        titulo: titulo.trim(),
        completada: Boolean(completada) // Por defecto false si no se envia
    };

    tareas.push(nuevaTarea);
    guardarTareas(tareas);

    // Codigo 201 indica que el recurso fue creado exitosamente en el servidor
    res.status(201).json({
        estado: 'ok',
        mensaje: 'Tarea creada correctamente',
        data: nuevaTarea
    });
});

// 3. PUT /api/tareas/:id -> Edicion total del recurso (200 OK / 400 / 404 Not Found)
app.put('/api/tareas/:id', verificarToken, (req, res) => {
    const idBuscado = parseInt(req.params.id);
    const { titulo, completada } = req.body;

    if (!titulo || typeof completada !== 'boolean') {
        return res.status(400).json({
            estado: 'error',
            mensaje: 'Se requiere "titulo" (texto) y "completada" (booleano) para actualizar.'
        });
    }

    const tareas = leerTareas();
    const indice = tareas.findIndex(t => t.id === idBuscado);

    // Si el ID no existe en el JSON, respondemos 404 Not Found
    if (indice === -1) {
        return res.status(404).json({
            estado: 'error',
            mensaje: `No se encontro ninguna tarea con el ID ${idBuscado}.`
        });
    }

    // Actualizamos usando spread operator para mantener integridad del objeto
    tareas[indice] = {
        ...tareas[indice],
        titulo: titulo.trim(),
        completada: completada
    };

    guardarTareas(tareas);

    res.status(200).json({
        estado: 'ok',
        mensaje: 'Tarea actualizada correctamente',
        data: tareas[indice]
    });
});

// 4. DELETE /api/tareas/:id -> Eliminacion definitiva (200 OK / 404 Not Found)
app.delete('/api/tareas/:id', verificarToken, (req, res) => {
    const idBuscado = parseInt(req.params.id);
    const tareas = leerTareas();
    const indice = tareas.findIndex(t => t.id === idBuscado);

    if (indice === -1) {
        return res.status(404).json({
            estado: 'error',
            mensaje: `No se puede eliminar: ID ${idBuscado} no encontrado.`
        });
    }

    // Eliminamos el elemento con splice y guardamos el arreglo resultante
    const tareaEliminada = tareas.splice(indice, 1)[0];
    guardarTareas(tareas);

    res.status(200).json({
        estado: 'ok',
        mensaje: 'Tarea eliminada definitivamente',
        data: tareaEliminada
    });
});

// Arranque del servidor
app.listen(PORT, () => {
    console.log(`Servidor Express corriendo en http://localhost:${PORT}`);
});
