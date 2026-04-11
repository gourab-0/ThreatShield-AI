import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'

console.log('Mounting App...')
const root = document.getElementById('root')
if (!root) {
  console.error('Root element not found')
} else {
  ReactDOM.createRoot(root).render(<App />)
}
