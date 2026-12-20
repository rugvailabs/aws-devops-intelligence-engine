import express from 'express';
import mongoose from 'mongoose';
const app = express();
app.get('/health', (_, res) => res.status(mongoose.connection.readyState === 1 ? 200 : 503).json({database:mongoose.connection.readyState === 1}));
if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI required');
await mongoose.connect(process.env.MONGODB_URI);
app.listen(Number(process.env.PORT || 8080),'0.0.0.0');
