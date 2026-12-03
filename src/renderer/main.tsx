import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import { AppStoreProvider } from './state/store';
import './tokens.css';
import './styles.css';

const container = document.getElementById('root');

if (!container) {
  throw new Error('Renderer root element was not found.');
}

createRoot(container).render(
  <React.StrictMode>
    <AppStoreProvider>
      <App />
    </AppStoreProvider>
  </React.StrictMode>,
);
