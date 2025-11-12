# Open Deception Platform - Setup Guide

This guide will help you set up and run the Open Deception Platform quickly.

## Prerequisites

- Python 3.8 or higher
- Node.js 14 or higher
- pip and npm

## Quick Setup

### Windows (recommended)

On Windows with Python 3.13, use a short-path virtual environment to avoid long path issues from the Microsoft Store installation:

```powershell
# Create a short-path venv and upgrade tooling
python -m venv C:\odp-venv
C:\odp-venv\Scripts\python.exe -m pip install --upgrade pip setuptools wheel

# Install API dependencies (quoted path handles spaces)
C:\odp-venv\Scripts\python.exe -m pip install --no-cache-dir -r "C:\Users\William Bates\Desktop\Open-Deception-Platform\api\requirements.txt"

# Optional: dashboard dependencies
cd "C:\Users\William Bates\Desktop\Open-Deception-Platform\dashboard"
npm install
cd ..\..
```

You can run without activating PowerShell scripts by calling the venv Python directly:

```powershell
cd "C:\Users\William Bates\Desktop\Open-Deception-Platform\api"
C:\odp-venv\Scripts\python.exe app.py
```

If you prefer activation and see an execution policy error, either start a non-restricted PowerShell session or use the direct python.exe path as shown above.

### 1. Install Dependencies

```bash
# Install Python dependencies
pip install -r requirements.txt

# Install dashboard dependencies
cd dashboard
npm install
cd ..
```

### 2. Start the Platform

#### Terminal 1 - API Server
```bash
cd api
python app.py
```
The API will be available at `http://localhost:5000`

#### Terminal 2 - Dashboard
```bash
cd dashboard
npm start
```
The dashboard will be available at `http://localhost:3000`

### 3. Deploy Your First Honeypot

1. Open the dashboard at `http://localhost:3000`
2. Click "Deploy New Asset"
3. Select a honeypot type (HTTP, FTP, or SSH)
4. Configure the port (use high ports like 8080, 2121, 2222)
5. Click "Deploy"

## Testing the Setup

### Test the API
```bash
# Check API health
curl http://localhost:5000/health

# List assets
curl http://localhost:5000/assets

# Deploy an HTTP honeypot
curl -X POST http://localhost:5000/assets/deploy \
  -H "Content-Type: application/json" \
  -d '{"type": "http", "config": {"port": 8080, "host": "0.0.0.0"}}'
```

### Test Honeypots

Once deployed, you can test the honeypots:

```bash
# Test HTTP honeypot
curl http://localhost:8080

# Test FTP honeypot
telnet localhost 2121

# Test SSH honeypot
ssh -p 2222 test@localhost
```

## Configuration

The platform uses the configuration file at `config/config.yaml`. Key settings:

- **Logging**: Configure log levels and output
- **Honeypots**: Enable/disable honeypot types and set defaults
- **Plugins**: Configure plugin loading
- **Database**: Set database connection (SQLite by default)

## Troubleshooting

### Common Issues

1. **Port conflicts**: Use different ports if defaults are taken
2. **Permission errors**: Use ports > 1024 or run with appropriate permissions
3. **Module import errors**: Ensure all dependencies are installed
4. **Dashboard not loading**: Check that both API and dashboard are running

### Logs

Check logs for debugging:
- API logs: Console output from `python app.py`
- Dashboard logs: Browser console
- Honeypot logs: Check the logs directory

## Next Steps

- Read the full documentation in the `docs/` directory
- Explore the API documentation at `http://localhost:5000/docs`
- Check out the example configurations in `config/`
- Review the test suite in `tests/`

## Development Mode

For development, you can run tests:

```bash
# Run all tests
python -m unittest discover tests/

# Run specific test
python -m unittest tests.test_orchestrator
```

## Production Deployment

For production deployment:

1. Use a proper WSGI server (gunicorn, uvicorn)
2. Set up reverse proxy (nginx)
3. Configure proper authentication
4. Set up log rotation
5. Use environment variables for sensitive configuration
6. Deploy in isolated network segments

See the full documentation for detailed production deployment guidelines.