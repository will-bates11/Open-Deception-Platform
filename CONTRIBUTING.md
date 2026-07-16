# Contributing to Open Deception Platform

Thank you for your interest in contributing to the Open Deception Platform! This document provides guidelines and instructions for contributing.

## Code of Conduct

Please be respectful and considerate in all interactions. We aim to maintain a welcoming and inclusive community.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/Open-Deception-Platform.git`
3. Create a new branch: `git checkout -b feature/your-feature-name`
4. Set up your development environment (see Development Setup below)

## Development Setup

### Prerequisites

- Python 3.10, 3.11, or 3.12
- Node.js 22
- Docker (optional, but recommended)

### Installation

```bash
# Create and activate virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
python -m pip install --require-hashes -r requirements.lock
python -m pip install --require-hashes -r dev-requirements.lock

# Set up pre-commit hooks (recommended)
pre-commit install
```

### Running Tests

```bash
# Run all tests
python -m pytest tests/

# Run with coverage
python -m pytest tests/ --cov=core --cov=api --cov=honeypots

# Run specific test file
python -m pytest tests/test_orchestrator.py
```

### Code Quality

We use [ruff](https://docs.astral.sh/ruff/) for linting and formatting:

```bash
# Format code
make format
# Equivalent: ruff format .

# Lint code
make lint
# Equivalent: ruff check .

# Run both lint and tests
make check
```

Type checking with mypy:
```bash
python -m mypy core/ api/ honeypots/
```

## Development Guidelines

### Code Style

- Follow PEP 8 style guide (enforced by ruff)
- Use type hints for all function parameters and return values
- Maximum line length: 120 characters
- Use descriptive variable names
- Write docstrings for all public functions and classes

### Example:

```python
def deploy_asset(self, asset_type: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Deploy a new asset with the specified type and configuration.
    
    Args:
        asset_type: Type of asset to deploy
        config: Optional configuration for the asset
        
    Returns:
        Dict containing asset information
        
    Raises:
        DeploymentError: If deployment fails
    """
    # Implementation here
```

### Commit Messages

- Use clear, descriptive commit messages
- Start with a verb in present tense (Add, Fix, Update, Remove)
- Keep the first line under 72 characters
- Add more details in the body if needed

Example:
```
Fix duplicate code in orchestrator config loading

Removed unreachable code block that was duplicating the config loading
logic. This improves maintainability and reduces confusion.
```

### Branch Naming

- Feature branches: `feature/description`
- Bug fixes: `fix/description`
- Documentation: `docs/description`
- Refactoring: `refactor/description`

## Testing Guidelines

### Writing Tests

- Write tests for all new features
- Maintain or improve code coverage
- Use descriptive test names that explain what is being tested
- Follow the AAA pattern: Arrange, Act, Assert

Example:
```python
def test_deploy_valid_asset(self):
    """Test deploying a valid HTTP honeypot."""
    # Arrange
    config = {'port': 8080, 'host': '127.0.0.1'}
    
    # Act
    result = self.orchestrator.deploy_asset('http', config)
    
    # Assert
    self.assertIsNotNone(result)
    self.assertEqual(result['type'], 'http')
    self.assertEqual(result['status'], 'running')
```

### Test Coverage

- Aim for at least 80% code coverage
- Focus on testing critical paths and edge cases
- Don't test external dependencies (mock them instead)

## Pull Request Process

1. Ensure all tests pass
2. Update documentation if needed
3. Run code quality tools (`make lint` and `make format`)
4. Create a pull request with a clear description
5. Reference any related issues
6. Wait for review and address feedback

### Pull Request Template

```markdown
## Description
Brief description of the changes

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update

## Testing
Describe the tests you've added or updated

## Checklist
- [ ] Tests pass locally
- [ ] Code follows style guidelines
- [ ] Documentation updated
- [ ] No security vulnerabilities introduced
```

## Adding New Features

### Adding a New Honeypot

1. Create a new directory under `honeypots/`
2. Implement the honeypot class extending `BaseHoneypot`
3. Register it in `honeypots/factory.py`
4. Add tests in `tests/test_honeypots.py`
5. Update documentation

### Adding a New Plugin

1. Create a new directory under `plugins/`
2. Implement the plugin interface
3. Register it with the plugin manager
4. Add tests
5. Update documentation

## Documentation

- Update relevant documentation when making changes
- Use clear, concise language
- Include code examples where appropriate
- Keep the README.md up to date

## Security

- Never commit secrets or credentials
- Review SECURITY.md for security guidelines
- Report security vulnerabilities privately
- Run security checks before submitting PRs

## Questions?

If you have questions:
- Check existing documentation
- Review closed issues and PRs
- Open a new issue with the question label

## License

By contributing, you agree that your contributions will be licensed under the same license as the project.
