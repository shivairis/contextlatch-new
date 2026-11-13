import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import './layout.css';
import './styles.css';
import './theme.css';
import './modern-ui.css';
import './premium-tokens.css';
import './product-ui.css';

createRoot(document.getElementById('root')!).render(
  <React.StrictMode><App /></React.StrictMode>,
);
